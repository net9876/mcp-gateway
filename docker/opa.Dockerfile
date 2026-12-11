# OPA sidecar for Container Apps: the official static image with the gateway's policies.
# Registry data is pushed by the gateway at start-up and on every registry change.
FROM openpolicyagent/opa:1.23.2-static
COPY policies /policies
# Loopback only: the gateway container shares the replica's network namespace.
CMD ["run", "--server", "--addr=127.0.0.1:8181", "--log-level=error", "/policies/mcpgw"]
