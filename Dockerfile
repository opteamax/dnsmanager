# ── Build stage: compile wheels once so the runtime image stays slim ─────────
FROM python:3.12-slim-trixie AS build

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

# python3-saml needs xmlsec/libxml2 headers; psycopg[binary] does not need pg_config.
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential libxml2-dev libxmlsec1-dev libxmlsec1-openssl \
        libldap2-dev libsasl2-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*

# requirements.txt pins every package, transitive ones included, with hashes:
# what was reviewed and scanned is exactly what gets installed.
COPY app/requirements.txt /tmp/requirements.txt
RUN python -m venv /venv \
    && /venv/bin/pip install --upgrade pip \
    && /venv/bin/pip install --require-hashes -r /tmp/requirements.txt \
    # Test helpers of python-ldap and acme, with private keys for their tests.
    # Nothing uses them, and every secret scanner reports them. Removed here,
    # so that they are in no layer of the final image.
    && rm -r /venv/lib/python3.12/site-packages/slapdtest \
             /venv/lib/python3.12/site-packages/acme/_internal/tests \
    # Modules that load only on first use, checked now: xmlsec (SAML) refuses
    # to load next to an lxml built on a different libxml2, and Celery's Redis
    # transport has dependencies of its own. Fail the build, not the first
    # SAML sign-in or the worker's start.
    && /venv/bin/python -c "import lxml.etree, xmlsec, onelogin.saml2.auth, kombu.transport.redis, ldap, django_auth_ldap.backend, authlib.integrations.django_client, acme.client"

# ── Runtime stage ────────────────────────────────────────────────────────────
FROM python:3.12-slim-trixie

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/venv/bin:$PATH" \
    DJANGO_SETTINGS_MODULE=config.settings.production

# `apt-get upgrade`: the base image is rebuilt on its own schedule, and the
# security fixes Debian published since then belong in this image now.
RUN apt-get update && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends \
        libxmlsec1-openssl libxml2 libldap2 libsasl2-2 gettext curl ca-certificates \
        openssl socat cron \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 app

# acme.sh, for the deployments that want it (and for DNS providers the built-in
# ACME client does not speak). Pinned by version *and* checksum: it is a shell
# script fetched at build time, and "whatever the tag points at today" is not a
# dependency. To update: bump both, `curl -fsSL <url> | sha256sum`.
ARG ACME_SH_VERSION=3.1.8
ARG ACME_SH_SHA256=86aaff8ad8b4fd1c93a3fd376d2f7a90640d904fd84ccb28fdb60bdd72a1a3a7
RUN curl -fsSL -o /tmp/acme.sh.tar.gz \
        "https://github.com/acmesh-official/acme.sh/archive/refs/tags/${ACME_SH_VERSION}.tar.gz" \
    && echo "${ACME_SH_SHA256}  /tmp/acme.sh.tar.gz" | sha256sum -c - \
    && tar xzf /tmp/acme.sh.tar.gz -C /tmp \
    && mkdir -p /opt/acme.sh \
    && cp -r /tmp/acme.sh-${ACME_SH_VERSION}/. /opt/acme.sh/ \
    && chmod +x /opt/acme.sh/acme.sh \
    && rm -rf /tmp/acme.sh-${ACME_SH_VERSION} /tmp/acme.sh.tar.gz

COPY --from=build /venv /venv

# Nothing installs packages at runtime, so the installer goes: pip (and the
# copy of setuptools it vendors) is code the application never runs, and only
# shows up in vulnerability scans.
RUN /usr/local/bin/python -m pip uninstall -y -q pip \
    && rm -rf /venv/lib/python3.12/site-packages/pip /venv/lib/python3.12/site-packages/pip-* \
              /venv/bin/pip /venv/bin/pip3* /root/.cache

WORKDIR /app
COPY app/ /app/
# Translations: only the sources are in the repository.
RUN for po in locale/*/LC_MESSAGES/django.po; do \
        msgfmt --check-format -o "${po%.po}.mo" "$po" || exit 1; \
    done
COPY docker/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh \
    && mkdir -p /app/staticfiles /app/mediafiles /etc/dnsmanager/tls \
    && chown -R app:app /app/staticfiles /app/mediafiles /etc/dnsmanager/tls /opt/acme.sh

LABEL org.opencontainers.image.title="dnsmanager" \
      org.opencontainers.image.description="Web interface and API for PowerDNS" \
      org.opencontainers.image.licenses="Apache-2.0"

USER app
EXPOSE 8000
ENTRYPOINT ["/entrypoint.sh"]
CMD ["gunicorn", "config.wsgi:application", "--bind", "0.0.0.0:8000", "--workers", "3", "--timeout", "120"]
