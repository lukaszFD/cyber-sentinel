# ============================================================
# Cyber Sentinel — egress proxy of n8n (#83)
# ============================================================
# mitmproxy plus our rules (rules.py) and the log writer (egress.py).
# /ca holds the proxy's own certificate authority, /public only its
# certificate, for n8n.
# ============================================================
FROM mitmproxy/mitmproxy:12.3.2@sha256:1287b9c8624fb66542863408db36775f990404ad3963df85557ad430057e7687

COPY requirements.txt /app/requirements.txt
# Debian's waiting security updates; pip is not needed at runtime.
# hadolint ignore=DL3005
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir --no-deps --require-hashes -r /app/requirements.txt \
    && pip uninstall -y pip \
    && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin egress \
    && mkdir -p /ca /public && chown 10001 /ca /public && chmod 700 /ca
COPY rules.py egress.py /app/

USER 10001
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1

# hadolint ignore=DL3025
HEALTHCHECK --interval=10s --timeout=5s --retries=6 --start-period=20s \
    CMD python -c "import os,socket; socket.create_connection(('127.0.0.1', 8080), 3).close(); os.stat('/public/ca.pem')"

ENTRYPOINT ["mitmdump", "--quiet", "--set", "confdir=/ca", "--set", "connection_strategy=lazy", \
            "--listen-port", "8080", "--scripts", "/app/egress.py"]
