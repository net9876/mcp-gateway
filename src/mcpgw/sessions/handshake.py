"""Gateway-owned sessions for the 2025-era handshake model (PROTO-003, ADR 0009).

The SDK runs in stateless mode, so any replica can serve any request. This layer sits
between authentication and the SDK and gives handshake-era clients the session they
expect:

- ``initialize`` without ``Mcp-Session-Id``: a new session ID is created, stored in the
  ``StateStore`` with the calling agent as owner, and returned in the response header.
- any other request must carry a live session ID owned by the same agent on the same
  endpoint (``/mcp`` or ``/servers/{alias}/mcp``); otherwise 404 (unknown session) or
  400 (no session ID), as the 2025 specification says.
- ``DELETE`` ends the session.

Requests that declare a 2026-era protocol version (``MCP-Protocol-Version`` not in the
handshake list) are stateless by design and pass straight through.
"""

from __future__ import annotations

import json
import logging
import secrets
from typing import Any

from mcp.server.transport_security import TransportSecurityMiddleware, TransportSecuritySettings
from mcp_types.version import HANDSHAKE_PROTOCOL_VERSIONS
from starlette.requests import Request
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from mcpgw.audit.events import AuditEvent, AuditSink
from mcpgw.dataplane.gateway import SCOPE_KEY
from mcpgw.sessions.store import SessionRecord, StateStore

log = logging.getLogger(__name__)

SESSION_HEADER = b"mcp-session-id"
VERSION_HEADER = b"mcp-protocol-version"
POLICY_ID = "gateway.session"


def _owner(scope: Scope) -> str:
    """The client, plus tenant and user for a delegated token: one agent serving two users
    must not carry one user's session into the other's request (ADR 0018)."""
    token = getattr(scope.get("user"), "access_token", None)
    client = str(getattr(token, "client_id", "") or "")
    claims: dict[str, Any] = getattr(token, "claims", None) or {}
    user = claims.get("user")
    return f"{client}|{claims.get('tid', '')}|{user}" if client and user else client


def _client(scope: Scope) -> str:
    token = getattr(scope.get("user"), "access_token", None)
    return str(getattr(token, "client_id", "") or "")


def _initialize_version(body: bytes) -> str | None:
    """The requested protocol version if the body is (or, in a 2025-03-26 batch,
    contains) an ``initialize`` request; otherwise None."""
    try:
        doc: Any = json.loads(body)
    except ValueError:
        return None
    for msg in doc if isinstance(doc, list) else [doc]:
        if isinstance(msg, dict) and msg.get("method") == "initialize":  # pyright: ignore[reportUnknownMemberType]
            params: Any = msg.get("params")  # pyright: ignore[reportUnknownMemberType]
            version: Any = params.get("protocolVersion") if isinstance(params, dict) else None  # pyright: ignore[reportUnknownMemberType]
            return str(version)[:20] if version else ""
    return None


async def _error(send: Send, status: int, code: int, message: str) -> None:
    body = json.dumps(
        {"jsonrpc": "2.0", "id": None, "error": {"code": code, "message": message}}
    ).encode()
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


class HandshakeSessions:
    def __init__(
        self,
        app: ASGIApp,
        store: StateStore,
        audit: AuditSink,
        security: TransportSecuritySettings | None = None,
    ) -> None:
        self.app = app
        self.store = store
        self.audit = audit
        # Host, Origin and Content-Type checks (PROTO-013) keep priority over session errors.
        self.security = TransportSecurityMiddleware(security)

    def _audit(self, scope: Scope, decision: str, action: str, error: str | None = None) -> None:
        self.audit.emit(
            AuditEvent(
                method=f"session/{action}",
                decision=decision,
                agent_id=_client(scope) or None,
                server=scope.get(SCOPE_KEY),
                policy_id=POLICY_ID,
                error_code=error,
            )
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = dict(scope.get("headers", []))
        version = headers.get(VERSION_HEADER)
        if version is not None and version.decode("latin-1") not in HANDSHAKE_PROTOCOL_VERSIONS:
            await self.app(scope, receive, send)  # 2026-era: stateless by design
            return

        method = scope.get("method", "")
        refused = await self.security.validate_request(Request(scope), is_post=method == "POST")
        if refused is not None:
            await refused(scope, receive, send)
            return
        session_id = headers.get(SESSION_HEADER)
        replay = receive
        if method == "POST" and session_id is None:
            body = await _read_body(receive)
            replay = _replayer(body, receive)
            requested = _initialize_version(body)
            if requested is not None:
                await self._open(scope, replay, send, requested)
                return
        if session_id is None:
            await _error(send, 400, -32600, "Bad Request: Missing session ID")
            return

        sid = session_id.decode("latin-1")
        record = await self.store.get(sid)
        if (
            record is None
            or record.owner != _owner(scope)
            or record.endpoint != (scope.get(SCOPE_KEY) or "")
        ):
            # Unknown, expired, or someone else's: indistinguishable to the caller.
            self._audit(scope, "deny", "lookup", "session_not_found")
            await _error(send, 404, -32001, "Session not found")
            return
        if method == "DELETE":
            await self.store.delete(sid)
            self._audit(scope, "allow", "close")
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b""})
            return
        await self.app(scope, replay, send)

    async def _open(self, scope: Scope, receive: Receive, send: Send, requested: str) -> None:
        sid = secrets.token_urlsafe(32)
        record = SessionRecord(
            owner=_owner(scope), endpoint=scope.get(SCOPE_KEY) or "", protocol_version=requested
        )
        if not await self.store.create(sid, record):
            self._audit(scope, "deny", "open", "too_many_sessions")
            await _error(send, 503, -32603, "Too many open sessions")
            return
        status: dict[str, int] = {}

        async def with_session_header(message: Message) -> None:
            if message["type"] == "http.response.start":
                status["code"] = int(message["status"])
                if status["code"] == 200:
                    message = {
                        **message,
                        "headers": [*message.get("headers", []), (SESSION_HEADER, sid.encode())],
                    }
            await send(message)

        try:
            await self.app(scope, receive, with_session_header)
        finally:
            if status.get("code") != 200:
                await self.store.delete(sid)
        if status.get("code") == 200:
            self._audit(scope, "allow", "open")


async def _read_body(receive: Receive) -> bytes:
    # The body is already bounded by BodyLimitMiddleware (POL-006).
    body = bytearray()
    while True:
        message = await receive()
        if message["type"] != "http.request":
            break
        body += message.get("body", b"")
        if not message.get("more_body", False):
            break
    return bytes(body)


def _replayer(body: bytes, receive: Receive) -> Receive:
    sent = False

    async def replay() -> Message:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return await receive()

    return replay
