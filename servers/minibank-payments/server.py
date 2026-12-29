# MiniBank payments for signed-in users (ADR 0018). The same two synthetic payments as
# servers/minibank-mcp-l2, but each is returned only to the users it is shared with, checked
# here on the user's own token. minibank-mcp-l2 stays the machine-only path.
import logging
import os
from typing import Annotated, Literal

import uvicorn
from access import Authenticator, RequireValidToken, Settings, may_read
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import BaseModel, Field

HOST = os.getenv("BIND_HOST", "127.0.0.1")
# The user is checked per request, so any Host may ask: the gateway uses the app's name.
mcp = FastMCP(
    "MiniBank payments",
    host=HOST,
    port=8000,
    stateless_http=True,
    json_response=True,
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
)
settings = Settings.from_env()


class Payment(BaseModel):
    payment_id: str
    status: Literal["held", "released"]
    reason: str


PAYMENTS = {
    "PAY-1042": Payment(payment_id="PAY-1042", status="held", reason="BEN_VERIFICATION"),
    "PAY-1030": Payment(payment_id="PAY-1030", status="released", reason="NONE"),
}


class RiskSignals(BaseModel):
    payment_id: str
    risk_level: Literal["low", "medium", "high"]
    signals: list[str]


# Synthetic, for the fraud agent (ADR 0019).
RISK = {
    "PAY-1042": RiskSignals(
        payment_id="PAY-1042",
        risk_level="medium",
        signals=["FIRST_PAYMENT_TO_BENEFICIARY", "BENEFICIARY_NAME_MISMATCH"],
    ),
    "PAY-1030": RiskSignals(payment_id="PAY-1030", risk_level="low", signals=[]),
}


@mcp.tool()
async def get_payment(
    payment_id: Annotated[str, Field(pattern=r"^PAY-[0-9]{4}$")],
) -> Payment:
    """Look up the current status of a synthetic payment shared with the signed-in user."""
    payment = PAYMENTS.get(payment_id)
    if not may_read(settings, payment_id) or payment is None:
        raise ToolError("No such payment, or it is not shared with this user.")
    return payment


@mcp.tool()
async def get_risk_signals(
    payment_id: Annotated[str, Field(pattern=r"^PAY-[0-9]{4}$")],
) -> RiskSignals:
    """Risk signals of a synthetic payment shared with the signed-in user."""
    signals = RISK.get(payment_id)
    if not may_read(settings, payment_id) or signals is None:
        raise ToolError("No such payment, or it is not shared with this user.")
    return signals


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    app = RequireValidToken(mcp.streamable_http_app(), Authenticator(settings))
    uvicorn.run(app, host=HOST, port=int(os.getenv("PORT", "8000")), access_log=False)
