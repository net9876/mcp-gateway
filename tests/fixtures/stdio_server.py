"""A tiny stdio MCP server for the stdio host tests (PROTO-006)."""

import os

from mcp.server.mcpserver import MCPServer

app = MCPServer("fixture-stdio")


@app.tool()
def echo(text: str) -> str:
    """Echo the text back."""
    return f"echo: {text}"


@app.tool()
def env(name: str) -> str:
    """Return an environment variable as the server process sees it."""
    return os.environ.get(name, "<unset>")


@app.tool()
def crash() -> str:
    """Exit the server process at once (restart behaviour test)."""
    os._exit(3)


if __name__ == "__main__":
    app.run("stdio")
