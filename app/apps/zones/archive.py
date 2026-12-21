"""Unpacking an upload that contains many zone files.

Migrations arrive as a directory of zone files, and a directory of zone files
arrives as an archive. This module turns one uploaded blob — a plain zone
file, a zip, or a tar in any of the usual compressions — into a list of
``(filename, text)`` pairs, and works out which zone each one is for.

Everything here treats the upload as hostile: archives are a classic path for
traversal ("../../etc/passwd"), for symlinks pointing out of the tree, and for
decompression bombs. Limits are enforced while unpacking, not afterwards.
"""

from __future__ import annotations

import io
import logging
import lzma
import re
import tarfile
import zipfile
import zlib
from dataclasses import dataclass

from django.utils.translation import gettext as _

from apps.core.exceptions import ValidationFailed

logger = logging.getLogger(__name__)

# An archive of a few thousand zones is plausible; a million files is not.
MAX_MEMBERS = 5000
MAX_MEMBER_BYTES = 32 * 1024 * 1024        # one very large zone file
MAX_TOTAL_BYTES = 256 * 1024 * 1024        # everything unpacked together

# Names that are usually not zone data: hidden files (".DS_Store"), macOS
# resource forks, and the documentation that always rides along in an export.
# Only a hint — "example.md" and "readme.io" are domains — so such a file is
# skipped when its content has no SOA record either, and is always listed.
# The dot rule deliberately requires a character after the dot:
# "./zones/example.com" is an ordinary relative path, not a hidden file, and
# tar writes it that way whenever an export was made with `tar -C dir .`.
IGNORED_NAMES = re.compile(
    r"(^|/)(\.[^/]|__MACOSX/|readme|license|changelog|makefile)", re.IGNORECASE
)
IGNORED_SUFFIXES = (".md", ".txt", ".pdf", ".png", ".jpg", ".gif", ".zip", ".gz", ".bz2",
                    ".xz", ".tar", ".sig", ".asc", ".key", ".private", ".sqlite3")

# An SOA record as far as its serial: prose that mentions SOA does not match.
# The parenthesis may be followed by line breaks, and by comments: those are
# removed first. Matching them here would make the time quadratic.
_SOA_DATA_RE = re.compile(r"\sSOA\s+\S+\s+[^\s(]+[\s(]*\d", re.IGNORECASE)
_COMMENT_RE = re.compile(r";[^\n]*")

# Blanks only, not \s: that also matches line breaks, and every blank line would
# be tried as the start of all those after it.
_ORIGIN_RE = re.compile(r"^[ \t]*\$ORIGIN[ \t]+(?P<origin>\S+)", re.IGNORECASE | re.MULTILINE)
_SOA_RE = re.compile(
    r"^(?P<name>[^\s;]\S*)[ \t]+(?:(?:\d\w*|IN)[ \t]+)*SOA\s", re.IGNORECASE | re.MULTILINE
)


def _normalise(name: str) -> str:
    """Drop the leading ``./`` that tar adds, so path rules see the real name.

    Bytes that are not UTF-8 are replaced: the name is stored and shown, and
    the database takes nothing else.
    """
    name = name.encode("utf-8", "replace").decode("utf-8").replace("\0", "")
    return re.sub(r"^(?:\./)+", "", name.replace("\\", "/"))


@dataclass
class ExtractedFile:
    filename: str
    content: str


def is_archive(filename: str, data: bytes) -> bool:
    """Is this upload an archive rather than a single zone file?

    Decided on content first — a tarball named ``zones.txt`` is still a
    tarball — with the extension only as a fallback for formats whose magic
    bytes we do not check.
    """
    if data[:4] == b"PK\x03\x04":
        return True
    if data[:6] in (b"\xfd7zXZ\x00",) or data[:2] == b"\x1f\x8b" or data[:3] == b"BZh":
        return True
    if len(data) > 262 and data[257:262] == b"ustar":
        return True
    return filename.lower().endswith((".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2",
                                      ".tar.xz", ".txz"))


def extract(filename: str, data: bytes) -> tuple[list[ExtractedFile], list[dict]]:
    """Return ``(files, skipped)`` from an uploaded archive or single file."""
    if not is_archive(filename, data):
        files, skipped = [], []
        _sort_in(filename, data, files, skipped)
        return files, skipped

    try:
        if data[:4] == b"PK\x03\x04" or filename.lower().endswith(".zip"):
            return _extract_zip(data)
        return _extract_tar(data)
    except _UNREADABLE as exc:
        raise ValidationFailed(_("That archive could not be read: %(error)s")
                               % {"error": exc}) from exc


# What zipfile and tarfile raise for archives that are damaged, cut short,
# encrypted (RuntimeError) or use an unsupported method (NotImplementedError,
# a RuntimeError as well).
_UNREADABLE = (zipfile.BadZipFile, tarfile.TarError, RuntimeError, EOFError, OSError,
               ValueError, zlib.error, lzma.LZMAError)


def _decode(raw: bytes) -> str:
    # Zone files are ASCII in practice; a stray byte in a comment must not fail
    # the whole import, so decoding is lenient and parsing is strict.
    return raw.decode("utf-8", "replace")


def _sort_in(name: str, raw: bytes, files: list[ExtractedFile], skipped: list[dict]) -> None:
    """Put one file among the zone files, or among the skipped ones with a reason."""
    if b"\0" in raw:
        # BIND journals, DNSSEC state, images. PostgreSQL cannot store them.
        skipped.append({"file": name, "reason": _("not a text file")})
        return
    content = _decode(raw)
    if _looks_unrelated(name) and not _SOA_DATA_RE.search(_COMMENT_RE.sub("", content)):
        skipped.append({"file": name, "reason": _("does not look like a zone file")})
        return
    files.append(ExtractedFile(filename=name, content=content))


def _looks_unrelated(name: str) -> bool:
    return bool(IGNORED_NAMES.search(name)) or name.lower().endswith(IGNORED_SUFFIXES)


def _safe_name(name: str) -> bool:
    """Reject anything that tries to escape the archive's own tree."""
    if name.startswith("/") or name.startswith("\\"):
        return False
    return ".." not in name.replace("\\", "/").split("/")


def _extract_zip(data: bytes) -> tuple[list[ExtractedFile], list[dict]]:
    files: list[ExtractedFile] = []
    skipped: list[dict] = []
    total = 0

    archive = zipfile.ZipFile(io.BytesIO(data))

    for info in archive.infolist()[:MAX_MEMBERS]:
        name = _normalise(info.filename)
        if info.is_dir():
            continue
        if not _safe_name(name):
            skipped.append({"file": name, "reason": _("unsafe path")})
            continue
        if info.file_size > MAX_MEMBER_BYTES:
            skipped.append({"file": name, "reason": _("file too large")})
            continue
        total += info.file_size
        if total > MAX_TOTAL_BYTES:
            skipped.append({"file": name, "reason": _("archive exceeds the size limit")})
            break
        with archive.open(info) as handle:
            _sort_in(name, handle.read(), files, skipped)

    if len(archive.infolist()) > MAX_MEMBERS:
        skipped.append({"file": "…", "reason": _("only the first %(count)d files were read")
                        % {"count": MAX_MEMBERS}})
    return files, skipped


def _extract_tar(data: bytes) -> tuple[list[ExtractedFile], list[dict]]:
    files: list[ExtractedFile] = []
    skipped: list[dict] = []
    total = 0

    # "r:*" auto-detects gzip, bzip2 and xz.
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as archive:
        for index, member in enumerate(archive):
            if index >= MAX_MEMBERS:
                skipped.append({"file": "…", "reason": _("only the first %(count)d files were read")
                                % {"count": MAX_MEMBERS}})
                break
            # Every member costs decompression, read or not: the stream has to
            # be decoded past it to reach the next header. So skipped members
            # count against the budget too — otherwise a small archive that
            # declares a few huge members keeps a worker busy for minutes.
            total += max(member.size, 0)
            if total > MAX_TOTAL_BYTES:
                skipped.append({"file": _normalise(member.name),
                                "reason": _("archive exceeds the size limit")})
                break
            # Symlinks and devices have no place in a zone-file upload, and a
            # symlink is how an archive reaches outside its own directory.
            if not member.isfile():
                if member.issym() or member.islnk():
                    skipped.append({"file": _normalise(member.name),
                                    "reason": _("links are not imported")})
                continue
            name = _normalise(member.name)
            if not _safe_name(name):
                skipped.append({"file": name, "reason": _("unsafe path")})
                continue
            if member.size > MAX_MEMBER_BYTES:
                skipped.append({"file": name, "reason": _("file too large")})
                continue
            handle = archive.extractfile(member)
            if handle is None:
                continue
            _sort_in(name, handle.read(), files, skipped)

    return files, skipped


def guess_zone_name(filename: str, content: str) -> str | None:
    """Work out which zone a file is for.

    In order of trust: the owner name of the SOA record, completed by the
    ``$ORIGIN`` in force at that line; then the first ``$ORIGIN``; then the
    file name. The file name is last because ``db.example.com`` and
    ``example.com.zone`` and ``example.com`` are all conventions, and none of
    them is authoritative about what is inside.
    """
    soa = _SOA_RE.search(content)
    origins = [(match.start(), match.group("origin").strip())
               for match in _ORIGIN_RE.finditer(content)]
    if soa:
        name = soa.group("name").strip()
        before = [origin for position, origin in origins if position < soa.start()]
        origin = before[-1].rstrip(".") if before else ""
        if name == "@":
            name = origin
        elif not name.endswith(".") and origin:
            # BIND writes its own files as "$ORIGIN com." and "example IN SOA".
            name = f"{name}.{origin}"
        name = name.rstrip(".")
        if name:
            return name

    for _position, origin in origins:
        if origin.rstrip(".") and origin != "@":
            return origin.rstrip(".")

    return _name_from_filename(filename)


def _name_from_filename(filename: str) -> str | None:
    base = filename.replace("\\", "/").split("/")[-1]
    for prefix in ("db.", "zone.", "master."):
        if base.lower().startswith(prefix):
            base = base[len(prefix):]
    for suffix in (".zone", ".db", ".dns", ".txt", ".conf", ".hosts"):
        if base.lower().endswith(suffix):
            base = base[: -len(suffix)]
    base = base.strip().strip(".")
    # A name has to look like one: at least two labels, or an .arpa zone.
    if not base or " " in base:
        return None
    if "." not in base:
        return None
    return base
