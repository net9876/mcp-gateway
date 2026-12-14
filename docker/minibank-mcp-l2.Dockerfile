# MiniBank payments MCP server, the gateway's copy (servers/minibank-mcp-l2, M6g).
# Internal upstream behind registry/servers/minibank-mcp-l2.yaml (http://minibank-mcp-l2/mcp).
# Stateless Streamable HTTP on 0.0.0.0:8000 (the app is internal-only). Runs non-root with a
# read-only root filesystem: nothing is written at run time.
FROM python:3.12-slim
RUN apt-get update && apt-get -y upgrade && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY servers/minibank-mcp-l2/requirements.txt .
RUN pip install --no-cache-dir --root-user-action=ignore -r requirements.txt \
 && (pip uninstall -y --root-user-action=ignore pip setuptools wheel || true)
COPY servers/minibank-mcp-l2/server.py ./
ENV BIND_HOST=0.0.0.0 PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001
EXPOSE 8000
CMD ["python", "server.py"]
