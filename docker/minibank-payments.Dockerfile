# MiniBank payments for signed-in users (servers/minibank-payments, ADR 0018).
# Internal upstream behind registry/servers/minibank-payments.yaml. Checks the user's token
# itself. Stateless Streamable HTTP on 0.0.0.0:8000, non-root, read-only root filesystem.
FROM python:3.12-slim
RUN apt-get update && apt-get -y upgrade && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY servers/minibank-payments/requirements.txt .
RUN pip install --no-cache-dir --root-user-action=ignore -r requirements.txt \
 && (pip uninstall -y --root-user-action=ignore pip setuptools wheel || true)
COPY servers/minibank-payments/server.py servers/minibank-payments/access.py ./
ENV BIND_HOST=0.0.0.0 PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001
EXPOSE 8000
CMD ["python", "server.py"]
