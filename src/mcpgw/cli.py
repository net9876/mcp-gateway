"""``mcpgw`` command line: serve the gateway and validate registry manifests."""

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


def _validate(args: argparse.Namespace) -> int:
    from mcpgw.registry.static import RegistryError, load_registry

    try:
        reg = load_registry(Path(args.registry_dir))
    except RegistryError as exc:
        print(f"invalid: {exc}", file=sys.stderr)
        return 1
    print(f"ok: {len(reg.servers)} servers, {len(reg.agents_by_client_id)} configured agents")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcpgw")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_serve = sub.add_parser("serve", help="run the gateway")
    p_serve.add_argument("--port", type=int, default=None)
    p_serve.set_defaults(func=_serve)
    p_val = sub.add_parser("validate", help="validate registry manifests")
    p_val.add_argument("--registry-dir", default="registry")
    p_val.set_defaults(func=_validate)
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
