"""Egress allow-list (SEC-003) and credential stripping (SEC-002)."""

from __future__ import annotations

import httpx2
import pytest

from mcpgw.dataplane.egress import EgressDenied, make_upstream_client

pytestmark = pytest.mark.anyio


@pytest.mark.req("SEC-003")
async def test_undeclared_host_blocked() -> None:
    seen: list[str] = []
    client = make_upstream_client(
        ("allowed.example",),
        timeout=5,
        transport_factory=lambda: httpx2.MockTransport(
            lambda r: seen.append(str(r.url)) or httpx2.Response(200)
        ),  # type: ignore[func-returns-value]
    )
    async with client:
        assert (await client.get("https://allowed.example/mcp")).status_code == 200
        with pytest.raises(EgressDenied):
            await client.get("https://169.254.169.254/metadata")
        with pytest.raises(EgressDenied):
            await client.get("https://evil.example/")
    assert seen == ["https://allowed.example/mcp"]


@pytest.mark.req("SEC-002")
async def test_stray_authorization_header_stripped() -> None:
    headers: list[dict[str, str]] = []

    def handler(r: httpx2.Request) -> httpx2.Response:
        headers.append(dict(r.headers))
        return httpx2.Response(200)

    client = make_upstream_client(
        ("h.example",), timeout=5, transport_factory=lambda: httpx2.MockTransport(handler)
    )
    async with client:
        await client.get("https://h.example/", headers={"Authorization": "Bearer leaked"})
    assert "authorization" not in {k.lower() for k in headers[0]}


def _resolver(addresses: list[str]):  # type: ignore[no-untyped-def]
    async def resolve(host: str, port: int) -> list[str]:
        return addresses

    return resolve


@pytest.mark.req("SEC-003")
@pytest.mark.parametrize(
    ("addresses", "private", "allowed"),
    [
        (["93.184.215.14"], False, True),
        (["10.1.2.3"], False, False),  # private, not allowed
        (["10.1.2.3"], True, True),  # private, manifest allows it
        (["169.254.169.254"], True, False),  # metadata: never
        (["93.184.215.14", "127.0.0.1"], False, False),  # any bad address refuses
        (["fe80::1"], True, False),  # IPv6 link-local
    ],
)
async def test_dns_resolution_checked(addresses: list[str], private: bool, allowed: bool) -> None:
    client = make_upstream_client(
        ("svc.example",),
        timeout=5,
        private_network=private,
        transport_factory=lambda: httpx2.MockTransport(lambda r: httpx2.Response(200)),
        resolver=_resolver(addresses),
    )
    async with client:
        if allowed:
            assert (await client.get("https://svc.example/mcp")).status_code == 200
        else:
            with pytest.raises(EgressDenied):
                await client.get("https://svc.example/mcp")


@pytest.mark.req("SEC-003")
async def test_redirects_not_followed() -> None:
    client = make_upstream_client(
        ("svc.example",),
        timeout=5,
        transport_factory=lambda: httpx2.MockTransport(
            lambda r: httpx2.Response(302, headers={"Location": "http://169.254.169.254/"})
        ),
    )
    async with client:
        assert (await client.get("https://svc.example/mcp")).status_code == 302
