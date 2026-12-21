"""Driving acme.sh.

For operators who already run acme.sh, or who need a DNS provider the built-in
client does not speak — acme.sh ships API support for well over a hundred of
them. The binary is in the image; this module renders the configuration and
runs it, so an operator configures a DNS API in a form instead of writing
shell.

Credentials for those APIs are the one secret this application stores in its
database (encrypted). They are passed to acme.sh through the environment, not
on the command line, so they never appear in a process listing. acme.sh keeps
those of the last run in its own files, readable for this application only.

Every certificate has an acme.sh home of its own. acme.sh prefers a saved
credential over a missing one, so in a shared home a certificate would use the
provider account of another one.
"""

from __future__ import annotations

import logging
import re
import shutil
import subprocess
import tempfile
from functools import lru_cache
from pathlib import Path

from django.conf import settings
from django.utils.translation import gettext as _

from apps.core.exceptions import BackendError, ValidationFailed
from apps.tls import storage

logger = logging.getLogger(__name__)

# Long enough for a DNS-01 order with a slow provider, short enough that a
# hung run does not hold a worker forever.
TIMEOUT_SECONDS = 900

# acme.sh's own RENEW_SKIP: by its schedule the certificate is not due, so it
# did nothing. That is an answer, not a failure.
EXIT_NOT_DUE = 2

# CAs that only register an account with an email address.
EMAIL_REQUIRED = {"zerossl", "https://acme.zerossl.com/v2/DV90"}

# Plugins for a DNS server on the same host: they run a command from their
# settings, or write to a file named there. Neither has a use in here.
LOCAL_PLUGINS = {"dns_nsd", "dns_maradns", "dns_lexicon"}

# Read by curl, for hosts that reach the provider only through a proxy.
PROXY_NAMES = {name for proxy in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")
               for name in (proxy, proxy.upper())}


def binary() -> str:
    return settings.TLS["acme_sh_path"]


def available() -> bool:
    return Path(binary()).exists()


@lru_cache
def _script(path: str) -> str:
    try:
        return Path(path).read_text(errors="replace")
    except OSError:
        return ""


@lru_cache
def _own_names(path: str) -> frozenset[str]:
    """The variables acme.sh itself reads or sets.

    Taken from the script, because each release adds some. Among them are the
    path of a file it executes and commands to run after a renewal.
    """
    found = re.findall(r"\$\{?#?([A-Za-z]\w*)|\b([A-Za-z]\w*)=", _script(path))
    return frozenset(read or assigned for read, assigned in found)


def refused_credentials(plugin: str, names) -> list[str]:
    """Those of ``names`` that must not reach acme.sh with this plugin.

    What a plugin does not mention is no credential of it.
    """
    from apps.tls.models import ENV_NAME_DENIED, ENV_NAME_RE

    source = _script(str(Path(binary()).parent / "dnsapi" / f"{plugin}.sh")) if plugin else ""
    own = _own_names(binary())
    refused = []
    for name in names:
        if name in PROXY_NAMES:
            continue
        if (not ENV_NAME_RE.fullmatch(name) or ENV_NAME_DENIED.fullmatch(name) or name in own
                or (source and not re.search(rf"\b{name}\b", source))):
            refused.append(name)
    return sorted(refused)


def require_remote_plugin(plugin: str) -> None:
    if plugin in LOCAL_PLUGINS:
        raise ValidationFailed(
            _("%(plugin)s works with programs or files of a DNS server on the same host and "
              "cannot be used here.") % {"plugin": plugin}
        )


def _run(certificate, arguments: list[str], *, accept: tuple[int, ...] = (0,)) -> int:
    """Run acme.sh and return its exit code; one not in ``accept`` is an error."""
    if not available():
        raise BackendError(
            _("acme.sh is not present in this image (%(path)s).") % {"path": binary()}
        )

    home = _home(certificate)
    command = [
        binary(),
        "--home", str(home),
        "--config-home", str(home / "config"),
        "--cert-home", str(home / "certs"),
        *arguments,
    ]

    # Credentials only. Stored values predating the checks are filtered here
    # too: LD_PRELOAD or PATH from the database would decide what runs.
    env = certificate.acme_sh_env
    refused = refused_credentials(certificate.acme_sh_dns_plugin, env)
    refused += [k for k, v in env.items() if any(c in v for c in "\0\r\n")]
    if refused:
        logger.warning("not passed to acme.sh for %s: %s", certificate.name,
                       ", ".join(sorted(set(refused))))
    environment = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LC_ALL": "C",
                   **{k: v for k, v in env.items() if k not in refused}}

    logger.info("running acme.sh: %s", " ".join(arguments[:6]))
    try:
        completed = subprocess.run(
            command,
            env=environment,
            capture_output=True,
            text=True,
            timeout=TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise BackendError(
            _("acme.sh did not finish within %(minutes)d minutes.")
            % {"minutes": TIMEOUT_SECONDS // 60}
        ) from exc

    output = (completed.stdout or "") + (completed.stderr or "")
    if completed.returncode not in accept:
        # acme.sh is chatty; the last lines are the ones that say what failed.
        tail = "\n".join(output.strip().splitlines()[-15:])
        raise BackendError(_("acme.sh failed:\n%(output)s") % {"output": tail})
    return completed.returncode


def issue(certificate, *, force: bool = False) -> tuple[bytes, bytes]:
    """Issue or renew with acme.sh. Returns the private key and the chain.

    When acme.sh finds the certificate not due yet, that is the pair it already
    has. Installing is left to the caller, which checks that both halves match.
    """
    require_remote_plugin(certificate.acme_sh_dns_plugin)
    arguments = ["--issue", "--server", certificate.acme_sh_ca or "letsencrypt"]
    for domain in certificate.domains:
        arguments += ["-d", domain]

    if certificate.acme_sh_dns_plugin:
        arguments += ["--dns", certificate.acme_sh_dns_plugin]
    else:
        # No DNS API configured: fall back to the webroot the bundled nginx
        # already serves, so a plain HTTP-01 issue needs no extra setup.
        arguments += ["--webroot", str(storage.tls_root() / "challenges")]

    if certificate.acme_sh_email:
        # Used when acme.sh registers at this CA, which the first issue does.
        arguments += ["-m", certificate.acme_sh_email]

    keylength = _keylength(certificate.key_type)
    arguments += ["--keylength", keylength]
    # acme.sh refuses P-256 without --force, even for a first certificate.
    if force or keylength == "ec-256":
        arguments.append("--force")

    _run(certificate, arguments, accept=(0, EXIT_NOT_DUE))

    # Fetched in a second step: acme.sh's own certificate home is an
    # implementation detail. ECDSA and RSA certificates of one name live side
    # by side there, and without --ecc the RSA one wins.
    with tempfile.TemporaryDirectory(dir=_home(certificate)) as temporary:
        key, chain = Path(temporary) / "privkey.pem", Path(temporary) / "fullchain.pem"
        install = [
            "--install-cert", "-d", certificate.primary_domain,
            "--key-file", str(key),
            "--fullchain-file", str(chain),
        ]
        if keylength.startswith("ec-"):
            install.append("--ecc")
        if certificate.acme_sh_ca:
            install += ["--server", certificate.acme_sh_ca]
        _run(certificate, install)
        return key.read_bytes(), chain.read_bytes()


def _home(certificate) -> Path:
    """The certificate's own acme.sh home."""
    split_shared_home()
    path = storage.acme_sh_dir(certificate.name)
    if not path.exists():
        storage.acme_sh_home(create=True)
        path.parent.mkdir(mode=0o700, exist_ok=True)
        path.mkdir(mode=0o700, exist_ok=True)
    return path


def split_shared_home() -> None:
    """Give every certificate its part of the home earlier versions shared.

    The CA accounts go along, or every certificate would register again, and
    so does what a plugin saved for itself, such as an acme-dns account whose
    name somebody has put into a CNAME. Credentials stay behind: they are
    passed on every run, and those in the shared file may be another
    certificate's. The shared files are removed at the end.
    """
    from apps.tls.models import Certificate

    shared = storage.acme_sh_home()
    old_config, old_certs = shared / "config", shared / "certs"
    if not old_config.exists() and not old_certs.exists():
        return

    with storage.locked():
        if not old_config.exists() and not old_certs.exists():
            return
        certificates = list(Certificate.objects.filter(mode=Certificate.Mode.ACME_SH))
        entered = {name for c in certificates for name in c.acme_sh_env_keys}
        for certificate in certificates:
            target = storage.acme_sh_dir(certificate.name)
            if target.exists():
                continue
            storage.acme_sh_home(create=True)
            target.parent.mkdir(mode=0o700, exist_ok=True)
            # Complete or not there at all: this may be interrupted.
            building = target.with_name(f".{target.name}.new")
            shutil.rmtree(building, ignore_errors=True)
            building.mkdir(mode=0o700)
            (building / "config").mkdir(mode=0o700)
            (building / "certs").mkdir(mode=0o700)
            for name in ("ca", "acmedns"):
                if (old_config / name).is_dir():
                    shutil.copytree(old_config / name, building / "config" / name)
            for name in (certificate.primary_domain, f"{certificate.primary_domain}_ecc"):
                if (old_certs / name).is_dir():
                    shutil.copytree(old_certs / name, building / "certs" / name)
            saved = _saved_by_plugin(old_config / "account.conf",
                                     certificate.acme_sh_dns_plugin, entered)
            if saved:
                storage.write_private(building / "config" / "account.conf", saved)
            building.rename(target)
        for path in (old_config, old_certs):
            shutil.rmtree(path, ignore_errors=True)
        logger.info("the shared acme.sh home was split up for %d certificate(s)",
                    len(certificates))


def _saved_by_plugin(path: Path, plugin: str, entered: set[str]) -> str:
    """The lines of an account.conf that ``plugin`` wrote and nobody entered."""
    source = _script(str(Path(binary()).parent / "dnsapi" / f"{plugin}.sh")) if plugin else ""
    if not source or not path.exists():
        return ""
    kept = []
    for line in path.read_text(errors="replace").splitlines():
        match = re.match(r"(?:SAVED_)?([A-Za-z]\w*)='", line)
        if match and match[1] not in entered and not refused_credentials(plugin, [match[1]]):
            kept.append(line + "\n")
    return "".join(kept)


def _keylength(key_type: str) -> str:
    return {"ecdsa-p256": "ec-256", "rsa-2048": "2048", "rsa-4096": "4096"}.get(
        key_type, "ec-256"
    )


def validate_plugin(name: str) -> str:
    """Reject anything that is not a plausible acme.sh DNS plugin name.

    The value ends up as a command-line argument, so it is checked rather than
    trusted — even though the call is made without a shell.
    """
    name = (name or "").strip()
    if not name:
        return ""
    if not re.fullmatch(r"dns_[a-z0-9_]{1,40}", name):
        raise ValidationFailed(
            _("A DNS API name looks like 'dns_cf' or 'dns_hetzner'.")
        )
    return name
