"""Offline development tokens (quick start without Azure). NOT for any shared environment.

    uv run python scripts/dev_token.py init            # writes .dev/jwks.json + .dev/key.pem
    uv run python scripts/dev_token.py token dev-agent  # prints a bearer token for that client ID

The gateway trusts these only when started with MCPGW_JWKS_FILE=.dev/jwks.json and
MCPGW_ISSUER=https://dev.mcpgw.invalid/v2.0 (see docker/compose.yaml).
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

DEV = Path(".dev")
ISSUER = "https://dev.mcpgw.invalid/v2.0"
AUDIENCE = "api://mcpgw-dev"
KID = "dev-1"


def init() -> None:
    DEV.mkdir(exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    (DEV / "key.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    jwk = json.loads(RSAAlgorithm.to_jwk(key.public_key()))
    jwk.update({"kid": KID, "use": "sig", "alg": "RS256"})
    (DEV / "jwks.json").write_text(json.dumps({"keys": [jwk]}, indent=2))
    print(f"wrote {DEV / 'jwks.json'} and {DEV / 'key.pem'}")


def token(client_id: str, roles: list[str], ttl: int = 3600) -> str:
    key = serialization.load_pem_private_key((DEV / "key.pem").read_bytes(), password=None)
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "azp": client_id,
        "sub": client_id,
        "roles": roles,
        "iat": now,
        "nbf": now,
        "exp": now + ttl,
    }
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": KID})  # type: ignore[arg-type]


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "init":
        init()
    elif len(sys.argv) >= 3 and sys.argv[1] == "token":
        roles = sys.argv[3].split(",") if len(sys.argv) > 3 else ["Mcp.Tools.Invoke"]
        print(token(sys.argv[2], [r for r in roles if r]))
    else:
        print(__doc__)
        sys.exit(2)
