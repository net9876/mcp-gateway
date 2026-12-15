"""``mcpgw`` command line: serve the gateway and manage registry manifests."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from mcpgw.audit.export import ExportStore


def _serve(args: argparse.Namespace) -> int:
    import uvicorn

    from mcpgw.app import create_app
    from mcpgw.config import Settings

    settings = Settings()
    uvicorn.run(create_app(settings), host=settings.bind_host, port=args.port or settings.port)
    return 0


def _namespace() -> str:
    import os

    from mcpgw.registry.manifest import DEFAULT_NAMESPACE

    return os.environ.get("MCPGW_GOVERNANCE_NAMESPACE", DEFAULT_NAMESPACE)


def _stdio_host(_: argparse.Namespace) -> int:
    from mcpgw.stdiohost import serve_stdio_host

    return serve_stdio_host()


def _manifest_validate(args: argparse.Namespace) -> int:
    """Validate the given files, then the whole registry (cross-file rules)."""
    from mcpgw.registry.manifest import (
        ManifestError,
        read_document,
        validate_agent,
        validate_server,
    )
    from mcpgw.registry.static import RegistryError, load_registry

    ns = _namespace()
    failed = False
    for f in args.files:
        path = Path(f)
        if not path.exists():
            print(f"skip  {f} (deleted)")
            continue
        try:
            doc = read_document(path)
            if path.parent.name == "agents":
                validate_agent(doc, source=path.name)
            else:
                validate_server(doc, namespace=ns, source=path.name)
            print(f"ok    {f}")
        except ManifestError as exc:
            failed = True
            for problem in exc.problems:
                print(f"error {f}: {problem}", file=sys.stderr)
        except Exception as exc:  # unreadable YAML/JSON
            failed = True
            print(f"error {f}: {exc}", file=sys.stderr)
    try:
        reg = load_registry(Path(args.registry_dir), env={}, namespace=ns)
    except RegistryError as exc:
        for problem in exc.problems:
            print(f"error {args.registry_dir}/{problem}", file=sys.stderr)
        return 1
    if failed:
        return 1
    print(f"ok: registry {args.registry_dir}: {len(reg.servers)} servers")
    return 0


def _database_url(args: argparse.Namespace) -> str:
    import os

    url = args.database_url or os.environ.get("MCPGW_DATABASE_URL")
    if not url:
        raise SystemExit("set MCPGW_DATABASE_URL or pass --database-url")
    return str(url)


def _db_upgrade(args: argparse.Namespace) -> int:
    import anyio

    from mcpgw.store.db import make_engine, upgrade

    async def run() -> None:
        engine = make_engine(_database_url(args))
        try:
            await upgrade(engine)
        finally:
            await engine.dispose()

    anyio.run(run)
    print("ok: database at head")
    return 0


def _manifest_apply(args: argparse.Namespace) -> int:
    import anyio

    from mcpgw.registry.static import RegistryError
    from mcpgw.store.apply import ApplyError, apply_all
    from mcpgw.store.db import make_engine, sessionmaker, transaction

    async def run() -> list[str]:
        engine = make_engine(_database_url(args))
        try:
            async with transaction(sessionmaker(engine)) as session:
                result = await apply_all(
                    session, Path(args.registry_dir), actor=args.actor, namespace=_namespace()
                )
                if args.dry_run:
                    await session.rollback()
                return result.changes
        finally:
            await engine.dispose()

    try:
        changes = anyio.run(run)
    except (ApplyError, RegistryError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    for line in changes:
        print(line)
    suffix = " (dry run, nothing written)" if args.dry_run else ""
    print(f"ok: {len(changes)} change(s){suffix}" if changes else "ok: no changes")
    return 0


def _ref(value: str) -> str:
    if "=" not in value or not value.split("=", 1)[0]:
        raise argparse.ArgumentTypeError("expected KEY=VALUE")
    return value


def _evidence(args: argparse.Namespace) -> int:
    """ONB-008: print the onboarding evidence bundle of one server as JSON."""
    import json
    import os

    import anyio

    from mcpgw.store.db import make_engine, sessionmaker, transaction
    from mcpgw.store.evidence import bundle

    db_url = args.database_url or os.environ.get("MCPGW_DATABASE_URL")
    if not db_url:
        print("error: no database (--database-url or MCPGW_DATABASE_URL)", file=sys.stderr)
        return 1
    refs = dict(r.split("=", 1) for r in args.ref)

    async def run() -> int:
        engine = make_engine(db_url)
        try:
            async with transaction(sessionmaker(engine)) as session:
                doc = await bundle(session, args.alias, references=refs)
        except LookupError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        finally:
            await engine.dispose()
        print(json.dumps(doc, indent=2, sort_keys=True))
        return 0

    return anyio.run(run)


def _probe(args: argparse.Namespace) -> int:
    """Probe upstreams; print protocol revision, tools and the pinned_tools block."""
    import os

    import anyio

    from mcpgw.dataplane.upstream import UpstreamPool
    from mcpgw.registry.static import RegistryError, load_registry
    from mcpgw.store.intake import probe, record

    try:
        reg = load_registry(Path(args.registry_dir), env={}, namespace=_namespace(), strict=False)
    except RegistryError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    aliases = sorted(reg.servers) if args.all else args.aliases
    unknown = [a for a in aliases if a not in reg.servers]
    if unknown or not aliases:
        print(f"error: unknown or no server alias: {', '.join(unknown) or '-'}", file=sys.stderr)
        return 1
    db_url = args.database_url or os.environ.get("MCPGW_DATABASE_URL")

    async def run() -> int:
        import os

        from mcpgw.credentials.store import secret_store_from

        pool = UpstreamPool(
            timeout=args.timeout,
            tools_cache_seconds=0,
            secrets=secret_store_from(  # same secret store settings as the gateway
                key_vault_url=os.environ.get("MCPGW_KEY_VAULT_URL"),
                azure_client_id=os.environ.get("MCPGW_AZURE_CLIENT_ID"),
                ttl=0,
            ),
        )
        failed = 0
        try:
            results = [await probe(pool, reg.servers[a]) for a in aliases]
        finally:
            await pool.aclose()
        for r in results:
            if r.error:
                failed += 1
                print(f"{r.alias}: ERROR {r.error}")
                continue
            print(
                f"{r.alias}: protocol {r.protocol_version}, {len(r.tools)} tools, {r.latency_ms} ms"
            )
            for name, found in r.findings().items():  # SEC-004
                print(f"  review {name}: " + "; ".join(str(f) for f in found))
            if args.pins:
                print(r.pins_yaml())
        if db_url:
            from mcpgw.store.db import make_engine, sessionmaker, transaction

            engine = make_engine(db_url)
            try:
                async with transaction(sessionmaker(engine)) as session:
                    for r in results:
                        for note in await record(
                            session, reg.servers[r.alias], r, actor=args.actor
                        ):
                            print(f"inventory: {note}")
            finally:
                await engine.dispose()
        return 1 if failed else 0

    return anyio.run(run)


def _kill_switch(args: argparse.Namespace) -> int:
    """suspend / reinstate / suspensions: write the database; replicas follow within 60 s."""
    import json

    import anyio

    from mcpgw.store import admin
    from mcpgw.store.db import make_engine, sessionmaker, transaction

    async def run() -> object:
        engine = make_engine(_database_url(args))
        try:
            async with transaction(sessionmaker(engine)) as s:
                if args.cmd == "suspend":
                    return admin.view(
                        await admin.suspend(
                            s, args.kind, args.target, reason=args.reason, actor=args.actor
                        )
                    )
                if args.cmd == "reinstate":
                    return admin.view(await admin.lift(s, args.id, actor=args.actor))
                return [admin.view(r) for r in await admin.active(s)]
        finally:
            await engine.dispose()

    try:
        out = anyio.run(run)
    except admin.AdminError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(out, indent=2))
    return 0


def _anchor(value: str) -> tuple[int, str]:
    seq, _, digest = value.partition(":")
    if not seq.isdigit() or len(digest) != 64:
        raise argparse.ArgumentTypeError(
            "expected SEQ:SHA256HEX, e.g. a segment line's last_seq:hash"
        )
    return int(seq), digest.lower()


def _audit_verify(args: argparse.Namespace) -> int:
    """Recompute the audit hash chain (AUD-003); exit 1 when it is broken."""
    import json
    from dataclasses import asdict

    import anyio

    from mcpgw.audit.chain import verify
    from mcpgw.audit.export import ExportError, export_anchors
    from mcpgw.store.db import make_engine, sessionmaker

    async def run() -> dict[str, object]:
        anchors = list(args.anchor)
        if args.export:
            store = _export_store(args.export)
            try:
                anchors += await export_anchors(store)
            finally:
                await store.aclose()
        engine = make_engine(_database_url(args))
        try:
            report = await verify(sessionmaker(engine), from_seq=args.from_seq, anchors=anchors)
        finally:
            await engine.dispose()
        return asdict(report)

    try:
        out = anyio.run(run)
    except ExportError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(out, indent=2))
    return 0 if out["ok"] else 1


def _export_target(value: str | None) -> str:
    import os

    target = value or os.environ.get("MCPGW_AUDIT_EXPORT_URL")
    if not target:
        raise SystemExit("set MCPGW_AUDIT_EXPORT_URL or pass the export container URL")
    return str(target)


def _export_store(target: str) -> ExportStore:
    import os

    from mcpgw.audit.export import store_from

    return store_from(target, client_id=os.environ.get("MCPGW_AZURE_CLIENT_ID") or None)


def _audit_export(args: argparse.Namespace) -> int:
    """Export the chain up to the cutoff to write-once storage; exit 1 on a problem."""
    import json
    from dataclasses import asdict
    from datetime import UTC, datetime

    import anyio

    from mcpgw.audit.export import ExportError, export
    from mcpgw.store.db import make_engine, sessionmaker

    cutoff = None
    if args.cutoff:
        cutoff = datetime.fromisoformat(args.cutoff.replace("Z", "+00:00"))
        if cutoff.tzinfo is None:
            cutoff = cutoff.replace(tzinfo=UTC)

    async def run() -> dict[str, object]:
        store = _export_store(_export_target(args.to))
        engine = make_engine(_database_url(args))
        try:
            return asdict(await export(sessionmaker(engine), store, cutoff=cutoff))
        finally:
            await engine.dispose()
            await store.aclose()

    try:
        out = anyio.run(run)
    except ExportError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(out, indent=2))
    return 0 if out["ok"] else 1


def _audit_verify_export(args: argparse.Namespace) -> int:
    """Recompute an export from its blobs alone (no database); exit 1 when broken."""
    import json
    from dataclasses import asdict

    import anyio

    from mcpgw.audit.export import ExportError, verify_export

    async def run() -> dict[str, object]:
        store = _export_store(_export_target(args.source))
        try:
            return asdict(await verify_export(store))
        finally:
            await store.aclose()

    try:
        out = anyio.run(run)
    except ExportError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(out, indent=2))
    return 0 if out["ok"] else 1


def _shadow_report(args: argparse.Namespace) -> int:
    """POL-004: where the shadow policy disagrees with the enforced one."""
    import fileinput
    import json

    from mcpgw.policy.shadow_report import differs, report

    with fileinput.input(files=args.files or ("-",), encoding="utf-8") as lines:
        summary = report(lines, top=args.top)
    print(json.dumps(summary, indent=2))
    return 1 if args.fail_on_diff and differs(summary) else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcpgw")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_serve = sub.add_parser("serve", help="run the gateway")
    p_serve.add_argument("--port", type=int, default=None)
    p_serve.set_defaults(func=_serve)
    p_sh = sub.add_parser(
        "stdio-host", help="serve one stdio MCP server over Streamable HTTP (MCPGW_STDIO_*)"
    )
    p_sh.set_defaults(func=_stdio_host)
    p_man = sub.add_parser("manifest", help="registry manifests")
    man = p_man.add_subparsers(dest="manifest_cmd", required=True)
    p_mv = man.add_parser("validate", help="validate manifests (schema, egress, cross-file)")
    p_mv.add_argument("files", nargs="*", help="manifest files to report on individually")
    p_mv.add_argument("--registry-dir", default="registry")
    p_mv.set_defaults(func=_manifest_validate)
    p_ma = man.add_parser("apply", help="make the registry database match the manifests")
    p_ma.add_argument("--all", action="store_true", required=True, help="apply the whole registry")
    p_ma.add_argument("--registry-dir", default="registry")
    p_ma.add_argument("--database-url", default=None)
    p_ma.add_argument("--actor", default="cli", help="recorded in the admin audit (AUD-002)")
    p_ma.add_argument("--dry-run", action="store_true")
    p_ma.set_defaults(func=_manifest_apply)
    p_pr = sub.add_parser("probe", help="intake probe: protocol revision and tool inventory")
    p_pr.add_argument("aliases", nargs="*")
    p_pr.add_argument("--all", action="store_true")
    p_pr.add_argument("--pins", action="store_true", help="print the pinned_tools manifest block")
    p_pr.add_argument("--registry-dir", default="registry")
    p_pr.add_argument(
        "--database-url", default=None, help="record results (else MCPGW_DATABASE_URL)"
    )
    p_pr.add_argument("--actor", default="cli")
    p_pr.add_argument("--timeout", type=float, default=30.0)
    p_pr.set_defaults(func=_probe)
    p_ev = sub.add_parser("evidence", help="onboarding evidence bundle of a server (ONB-008)")
    p_ev.add_argument("alias")
    p_ev.add_argument("--database-url", default=None, help="else MCPGW_DATABASE_URL")
    p_ev.add_argument(
        "--ref",
        action="append",
        default=[],
        type=_ref,
        metavar="KEY=VALUE",
        help="evidence kept elsewhere: image digest, scan run, SBOM, approval PR (repeatable)",
    )
    p_ev.set_defaults(func=_evidence)
    p_su = sub.add_parser("suspend", help="kill switch: suspend a server, tool, agent or user")
    p_su.add_argument("kind", choices=["server", "tool", "agent", "user"])
    p_su.add_argument("target", help="server alias, '<alias>.<tool>', agent name or user object ID")
    p_su.add_argument("--reason", required=True)
    p_su.add_argument("--actor", default="cli")
    p_su.add_argument("--database-url", default=None)
    p_su.set_defaults(func=_kill_switch)
    p_re = sub.add_parser("reinstate", help="lift a suspension by id")
    p_re.add_argument("id", type=int)
    p_re.add_argument("--actor", default="cli")
    p_re.add_argument("--database-url", default=None)
    p_re.set_defaults(func=_kill_switch)
    p_ls = sub.add_parser("suspensions", help="list active suspensions")
    p_ls.add_argument("--database-url", default=None)
    p_ls.set_defaults(func=_kill_switch)
    p_db = sub.add_parser("db", help="registry database")
    dbs = p_db.add_subparsers(dest="db_cmd", required=True)
    p_up = dbs.add_parser("upgrade", help="run migrations to the latest revision")
    p_up.add_argument("--database-url", default=None)
    p_up.set_defaults(func=_db_upgrade)
    p_au = sub.add_parser("audit", help="audit hash chain")
    aud = p_au.add_subparsers(dest="audit_cmd", required=True)
    p_av = aud.add_parser("verify", help="recompute the hash chain in the database")
    p_av.add_argument("--from-seq", type=int, default=1)
    p_av.add_argument(
        "--anchor",
        type=_anchor,
        action="append",
        default=[],
        help="SEQ:HASH that must match (from a segment line or an export manifest)",
    )
    p_av.add_argument(
        "--export",
        default=None,
        metavar="URL_OR_DIR",
        help="also match every manifest of this export (container URL or directory)",
    )
    p_av.add_argument("--database-url", default=None)
    p_av.set_defaults(func=_audit_verify)
    p_ae = aud.add_parser("export", help="export the chain up to the cutoff to WORM storage")
    p_ae.add_argument(
        "--to",
        default=None,
        metavar="URL_OR_DIR",
        help="blob container URL or directory (else MCPGW_AUDIT_EXPORT_URL)",
    )
    p_ae.add_argument(
        "--cutoff", default=None, help="ISO time; default: start of the current UTC day"
    )
    p_ae.add_argument("--database-url", default=None)
    p_ae.set_defaults(func=_audit_export)
    p_ax = aud.add_parser("verify-export", help="recompute an export from its blobs alone")
    p_ax.add_argument(
        "source",
        nargs="?",
        default=None,
        metavar="URL_OR_DIR",
        help="blob container URL or directory (else MCPGW_AUDIT_EXPORT_URL)",
    )
    p_ax.set_defaults(func=_audit_verify_export)
    p_po = sub.add_parser("policy", help="policy rollout")
    pol = p_po.add_subparsers(dest="policy_cmd", required=True)
    p_sr = pol.add_parser(
        "shadow-report",
        help="where the shadow policy disagrees with the enforced one (audit JSON lines)",
    )
    p_sr.add_argument("files", nargs="*", help="audit log files; none or '-' = stdin")
    p_sr.add_argument("--top", type=int, default=50, help="differences to list")
    p_sr.add_argument(
        "--fail-on-diff", action="store_true", help="exit 1 if any decision would change"
    )
    p_sr.set_defaults(func=_shadow_report)
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
