# MiniBank policy MCP server, the gateway's copy (servers/minibank-policy-mcp, M6g).
# Internal upstream behind registry/servers/minibank-policy-mcp.yaml
# (http://minibank-policy-mcp/mcp). The synthetic policy library is part of the image; the
# server has no Azure SDK, no identity and reads nothing outside /app/policy-library.
# Stateless Streamable HTTP on 0.0.0.0:8000, non-root, read-only root filesystem.
FROM python:3.12-slim
RUN apt-get update && apt-get -y upgrade && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY servers/minibank-policy-mcp/requirements.txt .
RUN pip install --no-cache-dir --root-user-action=ignore -r requirements.txt \
 && (pip uninstall -y --root-user-action=ignore pip setuptools wheel || true)
COPY servers/minibank-policy-mcp/server.py ./
COPY servers/minibank-policy-mcp/policy-library ./policy-library
ENV MCP_HOST=0.0.0.0 POLICY_DIR=/app/policy-library PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001
EXPOSE 8000
CMD ["python", "server.py"]
