# MiniBank payments MCP server (minibank-mcp-l2), the gateway's copy for onboarding (M6g).
#
# Copied unchanged from the MiniBank exercise server so the gateway can onboard it in its
# own lab environment without reaching MiniBank's: same tool, resource and prompt, same two
# synthetic payments. Only these comments were added. Served by docker/minibank-mcp-l2.Dockerfile
# behind registry/servers/minibank-mcp-l2.yaml.
import os
from typing import Literal

from mcp.server.fastmcp import FastMCP
from pydantic import BaseModel

mcp = FastMCP("MiniBank", host=os.getenv("BIND_HOST", "127.0.0.1"),
              port=8000, stateless_http=True, json_response=True)

class Payment(BaseModel):
    payment_id: str
    status: Literal["held", "released"]
    reason: str

@mcp.tool()
def get_payment(payment_id: Literal["PAY-1042", "PAY-1030"]) -> Payment:
    """Look up the current status of a synthetic payment."""
    if payment_id == "PAY-1042":
        return Payment(payment_id=payment_id, status="held", reason="BEN_VERIFICATION")
    return Payment(payment_id=payment_id, status="released", reason="NONE")

@mcp.resource("minibank://policies/beneficiary")
def beneficiary_policy() -> str:
    """Reference policy for the beneficiary verification hold."""
    return "BEN_VERIFICATION: Verify the beneficiary before releasing the payment."

@mcp.prompt()
def explain_hold(payment_id: str) -> str:
    """Prepare a support explanation using the payment record and policy."""
    return (f"Look up {payment_id} with get_payment. Read minibank://policies/beneficiary "
            "if the reason is BEN_VERIFICATION. Explain the status without changing it.")

if __name__ == "__main__":
    mcp.run(transport=os.getenv("MCP_TRANSPORT", "streamable-http"))
