"""Where certificate material lives on disk.

One volume, shared read-write with the workers and read-only with nginx:

    /etc/dnsmanager/tls/
        live/<name>/privkey.pem      0600  private key
        live/<name>/fullchain.pem    0644  certificate + chain
        live/<name>/request.csr      0644  CSR, for the upload workflow
        live/<name>/request.key      0600  its key, while another pair is in use
        acme/<account>/account.key   0600  ACME account key
        acme/acme.sh/<name>/         0700  acme.sh's own state, per certificate
        challenges/                  0755  HTTP-01 webroot
        servers/<name>.conf          0644  nginx server block, generated
        reload.stamp                       touched when nginx must reload

Keys are never written anywhere else — not into the database, not into the
audit log, not into a template.
"""

from __future__ import annotations

import fcntl
import logging
import os
import re
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from django.conf import settings

logger = logging.getLogger(__name__)

_SAFE_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
_held = threading.local()


def tls_root() -> Path:
    return Path(settings.TLS["directory"])


def _safe(name: str) -> str:
    """Refuse a name that could escape the directory it belongs in."""
    name = (name or "").strip().lower()
    if not _SAFE_NAME.match(name) or ".." in name:
        raise ValueError(f"unsafe certificate name: {name!r}")
    return name


@contextmanager
def locked():
    """One writer at a time on the certificate volume, across all containers.

    A server block is written after looking at the pair it names, and the pair
    is two files. Somebody else at work in between would have a block removed
    that is valid, or written for files that are gone. May be taken again by
    whoever holds it.
    """
    if getattr(_held, "depth", 0):
        _held.depth += 1
        try:
            yield
        finally:
            _held.depth -= 1
        return

    tls_root().mkdir(parents=True, exist_ok=True)
    descriptor = os.open(tls_root() / ".lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        _held.depth = 1
        try:
            yield
        finally:
            _held.depth = 0
    finally:
        os.close(descriptor)


def certificate_dir(name: str, *, create: bool = False) -> Path:
    path = tls_root() / "live" / _safe(name)
    if create:
        path.mkdir(parents=True, exist_ok=True)
        os.chmod(path, 0o750)
    return path


def acme_account_dir(account_id: int, *, create: bool = False) -> Path:
    path = tls_root() / "acme" / f"account-{int(account_id)}"
    if create:
        path.mkdir(parents=True, exist_ok=True)
        os.chmod(path, 0o700)
    return path


def acme_sh_home(*, create: bool = False) -> Path:
    path = tls_root() / "acme" / "acme.sh"
    if create:
        path.mkdir(parents=True, exist_ok=True)
        os.chmod(path, 0o700)
    return path


def acme_sh_dir(name: str) -> Path:
    """acme.sh's state for one certificate: its account, credentials and keys."""
    return acme_sh_home() / "certificates" / _safe(name)


def challenge_dir(*, create: bool = False) -> Path:
    path = tls_root() / "challenges" / ".well-known" / "acme-challenge"
    if create:
        path.mkdir(parents=True, exist_ok=True)
    return path


def servers_dir(*, create: bool = False) -> Path:
    path = tls_root() / "servers"
    if create:
        path.mkdir(parents=True, exist_ok=True)
    return path


def _write(path: Path, content: str | bytes, mode: int) -> None:
    """Replace ``path`` in one step: nginx may read it at any moment."""
    path.parent.mkdir(parents=True, exist_ok=True)
    data = content.encode() if isinstance(content, str) else content
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def write_private(path: Path, content: str | bytes) -> None:
    """Write a private key so that only the owner can ever read it.

    The temporary file is created 0600 before anything is written — a chmod
    afterwards leaves a window in which the key is world-readable.
    """
    _write(path, content, 0o600)


def write_public(path: Path, content: str | bytes) -> None:
    _write(path, content, 0o644)


def request_reload() -> None:
    """Ask the web server to pick up changed certificates.

    A stamp file rather than a signal: nginx runs in its own container, and
    handing this one the docker socket to send it a HUP would be a far larger
    privilege grant than "touch a file on a volume we already share". The nginx
    container watches its content and reloads when it changes.
    """
    # The content is what the other side compares: timestamps there have whole
    # seconds, and two changes can fall into one.
    write_public(tls_root() / "reload.stamp", f"{time.time_ns()}\n")
    logger.info("requested a web server reload")
