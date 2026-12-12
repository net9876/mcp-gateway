# syntax=docker/dockerfile:1
# stdio host (PROTO-006, SEC-008): one pinned stdio MCP server per container, served over
# Streamable HTTP on :8080. The server is installed at build time with `npm ci` from a
# committed package-lock.json (every dependency pinned with its integrity hash), so the
# container needs no package registry at run time.
#
# Build args select the server; the default is the conformance fixture:
#   SERVER_DIR  folder under docker/stdio-servers/ with package.json + package-lock.json
#   SERVER_BIN  entry point inside node_modules
# MCPGW_STDIO_COMMAND can be overridden at deploy time; see docs/adr/0010.
ARG NODE_IMAGE=node:22-bookworm-slim

FROM python:3.12-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.13 /uv /usr/local/bin/uv
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --locked --no-dev --no-install-project
COPY src ./src
RUN uv sync --locked --no-dev

FROM ${NODE_IMAGE} AS server
ARG SERVER_DIR=everything
WORKDIR /opt/server
COPY docker/stdio-servers/${SERVER_DIR}/package.json docker/stdio-servers/${SERVER_DIR}/package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund && npm cache clean --force

FROM ${NODE_IMAGE} AS node

FROM python:3.12-slim
RUN apt-get update && apt-get -y upgrade && rm -rf /var/lib/apt/lists/*
COPY --from=node /usr/local/bin/node /usr/local/bin/node
RUN useradd --uid 10001 --no-create-home --home-dir /nonexistent mcp
WORKDIR /app
COPY --from=build /app/.venv /app/.venv
COPY --from=build /app/src /app/src
COPY --from=server /opt/server /opt/server
ARG SERVER_BIN=/opt/server/node_modules/@modelcontextprotocol/server-everything/dist/index.js
ENV PATH="/app/.venv/bin:$PATH" PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    MCPGW_STDIO_COMMAND="[\"node\", \"${SERVER_BIN}\", \"stdio\"]"
# Non-root; nothing in the image is writable by the server user. Run with a read-only
# root filesystem where the platform allows it (compose: read_only + tmpfs /tmp).
USER 10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=6s CMD python -c "import urllib.request,sys;sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz').status==200 else 1)"
CMD ["mcpgw", "stdio-host"]
