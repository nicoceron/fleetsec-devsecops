# Pinned immutable base image digest (never :latest; Debian 13 Trixie resolves Bookworm libsqlite3/zlib CRITICAL CVEs)
FROM python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /srv/fleetsec

# Create non-root runtime user and isolated writable data/export paths
RUN groupadd --gid 10001 fleetsec && \
    useradd --uid 10001 --gid 10001 --shell /usr/sbin/nologin --create-home fleetsec && \
    mkdir -p /srv/fleetsec/exports /srv/fleetsec/data && \
    chown -R fleetsec:fleetsec /srv/fleetsec

COPY app/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=fleetsec:fleetsec app ./app

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=3)" || exit 1

CMD ["uvicorn", "app.main:get_asgi_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
