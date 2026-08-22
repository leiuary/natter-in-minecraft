# Pin both the Python release and Debian suite so APT sources cannot drift
# across Debian releases during a rebuild.
FROM python:3.11.16-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NATTER_DATA_DIR=/data

WORKDIR /app

# Keep the existing China-friendly TUNA mirror while retaining the Bookworm
# suites supplied by the base image. The natter system user's UID/GID are
# assigned by Debian during the build instead of being hard-coded.
RUN set -eux; \
    sed -E -i \
        -e 's|https?://deb.debian.org/debian-security|https://mirrors.tuna.tsinghua.edu.cn/debian-security|g' \
        -e 's|https?://deb.debian.org/debian|https://mirrors.tuna.tsinghua.edu.cn/debian|g' \
        /etc/apt/sources.list.d/debian.sources; \
    apt-get update; \
    apt-get install -y --no-install-recommends iptables nftables sudo; \
    rm -rf /var/lib/apt/lists/*; \
    groupadd --system natter; \
    useradd --system --gid natter --create-home --shell /usr/sbin/nologin natter; \
    printf '%s\n' 'natter ALL=(root) NOPASSWD: /usr/sbin/iptables, /usr/sbin/nft' \
        > /etc/sudoers.d/natter; \
    chmod 0440 /etc/sudoers.d/natter; \
    visudo -cf /etc/sudoers.d/natter; \
    install -d -o natter -g natter /data /app/test /app/test/lib

# The build context is natter-webui/, so the container uses the canonical
# application sources shared with local execution.
COPY requirements.txt ./
RUN pip install --no-cache-dir --disable-pip-version-check -r requirements.txt

COPY --chown=natter:natter app.py natter.py ./
COPY --chown=natter:natter templates/ ./templates/
COPY --chown=natter:natter static/ ./static/

USER natter:natter

EXPOSE 5000
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import json, urllib.request; opener = urllib.request.build_opener(urllib.request.ProxyHandler({})); assert json.load(opener.open('http://127.0.0.1:5000/api/health', timeout=3)).get('status') == 'ok'"]

STOPSIGNAL SIGTERM
CMD ["python", "app.py"]
