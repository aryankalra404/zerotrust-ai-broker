# The broker container judges build and run (sandbox/docs/broker-contract.md, section 8).
#
#   docker build -t ztbroker .
#   docker run --rm -p 8200:8200 \
#     -e SENTINEL_BROKER_TOKEN=<broker token> \
#     -e SENTINEL_UPSTREAM_URL=http://<tool server>:8100/mcp \
#     -e SENTINEL_APPROVER_URL=http://<tool server>:8102/approve \
#     -e SENTINEL_CATALOG_DIR=/catalog -v <catalog dir>:/catalog:ro \
#     -v <audit dir>:/data/audit [-v <key dir>:/data/keys] \
#     ztbroker
#
# Serves MCP on 0.0.0.0:8200/mcp, reads configuration only from environment variables, needs no internet at
# run time (bake any model weights into the image), and writes its audit log to /data/audit/audit.jsonl.
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never

# Dependencies first (cached layer): the vendored sandbox and the lockfile.
COPY sandbox ./sandbox
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project

# Our broker and its policies.
COPY src ./src
COPY policies ./policies
RUN uv sync --frozen --no-dev

ENV SENTINEL_BROKER_HOST=0.0.0.0 \
    SENTINEL_BROKER_PORT=8200 \
    SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
    SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
    ZTB_AUDIT_LOG=/data/audit/audit.jsonl \
    ZTB_KEY_DIR=/data/keys \
    ZTB_POLICY_DIR=/app/policies

# The signing key lives outside the audit volume (mount /data/keys to keep it across restarts, or pass
# ZTB_AUDIT_SIGNING_KEY as a base64 seed). Verification needs only the public key, embedded in the log.
RUN mkdir -p /data/audit /data/keys && chmod 700 /data/keys
VOLUME ["/data/audit", "/data/keys"]
EXPOSE 8200
CMD ["uv", "run", "--no-sync", "sentinel", "broker", "--module", "ztbroker.policy"]
