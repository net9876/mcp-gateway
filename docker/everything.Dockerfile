# syntax=docker/dockerfile:1
# server-everything over Streamable HTTP: the conformance fixture behind
# registry/servers/everything.yaml (http://everything/mcp).
#
# The server is installed at build time with `npm ci` from the lockfile the stdio host uses
# (docker/stdio-servers/everything: every dependency pinned with its integrity hash). Before
# this image the app ran `npx -y` at every start, which downloaded the package on each cold
# start and needed the npm registry at run time (NFR-PERF-001, M6h traces).
#
# Listens on PORT (default 3001) on HOST (default 0.0.0.0: ingress needs all interfaces).
ARG NODE_IMAGE=node:22-bookworm-slim

FROM ${NODE_IMAGE} AS server
WORKDIR /opt/server
COPY docker/stdio-servers/everything/package.json docker/stdio-servers/everything/package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund && npm cache clean --force

FROM ${NODE_IMAGE}
# The server needs only node at run time. The npm and corepack CLIs bundled in the base image
# are removed: they are unused here and carry their own dependency CVEs (trivy).
RUN apt-get update && apt-get -y upgrade && rm -rf /var/lib/apt/lists/* \
 && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
           /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack
COPY --from=server /opt/server /opt/server
ENV NODE_ENV=production HOME=/tmp PORT=3001 HOST=0.0.0.0
# Non-root; nothing in the image is writable by the server user.
USER 10001
EXPOSE 3001
CMD ["node", "/opt/server/node_modules/@modelcontextprotocol/server-everything/dist/index.js", "streamableHttp"]
