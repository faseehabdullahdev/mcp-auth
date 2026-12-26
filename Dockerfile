# syntax=docker/dockerfile:1

FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /build

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY pyproject.toml ./
COPY src ./src

RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir .


FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    PYTHONPATH="/app"

WORKDIR /app

RUN groupadd --system --gid 10001 mcpauth && \
    useradd --system --uid 10001 --gid mcpauth --home-dir /app --shell /sbin/nologin mcpauth && \
    mkdir -p /data && \
    chown -R mcpauth:mcpauth /app /data

COPY --from=builder /opt/venv /opt/venv
COPY src ./src
COPY demo ./demo
COPY mcp-auth.yaml ./mcp-auth.yaml

RUN chown -R mcpauth:mcpauth /app /data

USER mcpauth

EXPOSE 8085

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8085/health', timeout=2)"]

CMD ["mcp-auth", "serve", "--config", "mcp-auth.yaml", "--host", "0.0.0.0", "--port", "8085"]
