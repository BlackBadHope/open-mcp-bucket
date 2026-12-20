FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    OMB_HOST=0.0.0.0 \
    OMB_PORT=8765 \
    OMB_DB_PATH=/data/open_mcp_bucket.db

RUN useradd --create-home --shell /bin/sh omb
WORKDIR /app
COPY pyproject.toml LICENSE README.md ./
COPY open_mcp_bucket ./open_mcp_bucket

RUN pip install --no-cache-dir . && mkdir -p /data && chown -R omb:omb /app /data
USER omb

VOLUME ["/data"]
EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/health', timeout=3)" || exit 1

CMD ["open-mcp-bucket", "serve"]
