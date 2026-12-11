"""``mcpgw`` command line: serve the gateway and manage registry manifests."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcpgw")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_serve = sub.add_parser("serve", help="run the gateway")
    p_serve.add_argument("--port", type=int, default=None)
    p_serve.set_defaults(func=_serve)
    p_man = sub.add_parser("manifest", help="registry manifests")
    man = p_man.add_subparsers(dest="manifest_cmd", required=True)
    p_mv = man.add_parser("validate", help="validate manifests (schema, egress, cross-file)")
    p_mv.add_argument("files", nargs="*", help="manifest files to report on individually")
    p_mv.add_argument("--registry-dir", default="registry")
    p_mv.set_defaults(func=_manifest_validate)
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
