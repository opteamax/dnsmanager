"""DNSSEC operations: signing a zone, keys, DS hand-off and rollovers.

PowerDNS does the cryptography. This module decides what is safe to do next
and explains the consequences, which is the part that actually goes wrong in
practice — a key withdrawn one day too early takes a zone off the internet
just as effectively as deleting its NS records.
"""

from __future__ import annotations

import logging
import math
import re
from contextlib import contextmanager
from datetime import timedelta

from django.db import transaction
from django.utils import timezone
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy

from apps.core import audit
from apps.core.exceptions import Conflict, NotFound, PermissionDenied, ValidationFailed
from apps.dnssec.models import DS_TTL_WAIT, DelegationState, KeyRollover
from apps.pdns.client import get_client
from apps.zones.models import AccessLevel, Zone
from apps.zones.permissions import require

logger = logging.getLogger(__name__)

DEFAULT_ALGORITHM = "ECDSAP256SHA256"   # algorithm 13

# Algorithms offered when signing a zone. Deliberately short: the deprecated
# ones are still readable in an existing zone but must not be handed to
# someone setting up a new one.
OFFERED_ALGORITHMS = (
    ("ECDSAP256SHA256", gettext_lazy("ECDSA P-256 / SHA-256 (13) — recommended")),
    ("ECDSAP384SHA384", gettext_lazy("ECDSA P-384 / SHA-384 (14)")),
    ("ED25519", gettext_lazy("Ed25519 (15)")),
    ("ED448", gettext_lazy("Ed448 (16)")),
    ("RSASHA256", gettext_lazy("RSA / SHA-256 (8) — for registries that require RSA")),
    ("RSASHA512", gettext_lazy("RSA / SHA-512 (10)")),
)

# PowerDNS picks the size itself for every algorithm but RSA, where it refuses
# to create a key without one.
RSA_BITS = 2048

# How long to wait between rollover steps before the next one is safe. These
# are floors, not schedules: the real number is the TTL the parent publishes
# on the DS plus the slowest resolver's clock skew.
PROPAGATION_WAIT = timedelta(hours=24)

# What PowerDNS accepts by default (max-nsec3-iterations).
MAX_NSEC3_ITERATIONS = 100


@contextmanager
def _changing_keys(zone: Zone):
    """One key change at a time: each is judged by the keys there are now.

    The zone's row, not the lock of the record writers: those update the row
    while they hold theirs, so taking both here could deadlock.
    """
    with transaction.atomic():
        Zone.objects.select_for_update().get(pk=zone.pk)
        yield


def _remove_new_keys(client, zone: Zone, before: set[int]) -> None:
    """Take back what a failed change added, also a key whose creation timed out."""
    try:
        for key in client.list_cryptokeys(zone.name):
            if key["id"] not in before:
                client.delete_cryptokey(zone.name, key["id"])
    except Exception:
        logger.exception("could not remove the new keys of %s", zone.name)


# ─────────────────────────────────────────────────────────────────────────────
# Zone signing
# ─────────────────────────────────────────────────────────────────────────────

def zone_status(zone: Zone) -> dict:
    """Everything the DNSSEC page shows for a zone."""
    client = get_client()
    data = client.get_zone(zone.name, with_records=False)
    keys = client.list_cryptokeys(zone.name) if data.get("dnssec") else []

    delegation = getattr(zone, "delegation_state", None)
    published_ds = {_normalise_ds(ds) for ds in delegation.ds_published} if delegation else set()
    # Only a key that is published and signs can be what a DS points at.
    current_ds = {_normalise_ds(ds) for key in keys if key.get("active") and key.get("published")
                  for ds in (key.get("ds") or [])}
    rollover = zone.rollovers.filter(stage__in=_open_stages()).first()
    new_ids = set(rollover.new_key_ids) if rollover else set()

    return {
        "enabled": bool(data.get("dnssec")),
        "nsec3param": data.get("nsec3param", ""),
        "nsec3narrow": bool(data.get("nsec3narrow")),
        "keys": [{**_key_view(key), "takes_over": _takes_over(keys, _after(
            keys, {key["id"]: {"active": True}}))} for key in keys],
        "ds_records": sorted(current_ds),
        "ds_published": sorted(published_ds),
        # Recorded DS records stay on offer even when no key matches them any
        # more — a form without them would drop them from the record unnoticed.
        "ds_choices": sorted(current_ds | published_ds),
        # The warning that matters: keys have moved on but the parent still
        # points at something else, so validating resolvers may be about to
        # fail the whole zone.
        "ds_mismatch": bool(published_ds and not (published_ds & current_ds)),
        "ds_confirmed_at": delegation.confirmed_at if delegation else None,
        "registrar": delegation.registrar if delegation else "",
        "unsign_wait_hours": delegation.unsign_wait_hours if delegation else 0,
        "active_rollover": rollover,
        "rollover_kinds": _rollover_kinds(keys),
        "rollover_ds": sorted({_normalise_ds(ds) for key in keys
                               if key["id"] in new_ids and key.get("published")
                               for ds in (key.get("ds") or [])}),
        "rollover_can_cancel": bool(rollover) and (
            rollover.can_cancel or not new_ids <= {key["id"] for key in keys}),
        "rollover_back_step": rollover_back_step(rollover) if rollover else None,
    }


def _normalise_ds(value: str) -> str:
    """One spelling for a DS: ``dig`` prints upper case and splits the digest."""
    parts = value.split()
    return " ".join([*parts[:3], "".join(parts[3:]).lower()]) if len(parts) > 3 else value.strip()


def _bits(algorithm: str, bits: int | None = None) -> int | None:
    return bits or (RSA_BITS if algorithm.upper().startswith("RSA") else None)


def _key_view(key: dict) -> dict:
    return {
        "id": key.get("id"),
        "type": key.get("keytype"),
        "algorithm": key.get("algorithm"),
        "bits": key.get("bits"),
        "active": key.get("active"),
        "published": key.get("published"),
        "flags": key.get("flags"),
        "dnskey": key.get("dnskey", ""),
        "ds": key.get("ds") or [],
    }


def enable_dnssec(user, zone: Zone, *, algorithm: str = DEFAULT_ALGORITHM,
                  key_style: str = "csk", nsec3: bool = False,
                  nsec3_iterations: int = 0, nsec3_salt: str = "",
                  nsec3_narrow: bool = False) -> dict:
    """Sign a zone.

    ``key_style`` is either ``csk`` (one key does both jobs — simplest, and
    the right default) or ``split`` (a KSK the parent points at, plus a ZSK
    that signs the data and can be rolled without touching the registrar).
    """
    require(user, zone, AccessLevel.MANAGE)
    if key_style not in ("csk", "split"):
        raise ValidationFailed(_("Choose either a single key (CSK) or a KSK/ZSK pair."))
    if algorithm not in dict(OFFERED_ALGORITHMS):
        raise ValidationFailed(_("Unsupported algorithm."))
    # PowerDNS remembers the NSEC3 settings of an earlier signing.
    zone_update = {"dnssec": True, "nsec3param": "", "nsec3narrow": False}
    if nsec3:
        # iterations=0 is current best practice (RFC 9276): extra iterations
        # cost your own servers far more than they cost an attacker.
        salt = (nsec3_salt or "-").strip().lower()
        if salt != "-" and not re.fullmatch(r"(?:[0-9a-f]{2}){1,255}", salt):
            raise ValidationFailed(
                _("The NSEC3 salt is '-' or an even number of hexadecimal digits."))
        if not 0 <= int(nsec3_iterations) <= MAX_NSEC3_ITERATIONS:
            raise ValidationFailed(
                _("NSEC3 iterations must be between 0 and %(max)d.")
                % {"max": MAX_NSEC3_ITERATIONS})
        # The second field is the opt-out flag: answers would then say that
        # there may be unsigned delegations, and prove less.
        zone_update["nsec3param"] = f"1 0 {int(nsec3_iterations)} {salt}"
        zone_update["nsec3narrow"] = nsec3_narrow

    client = get_client()
    with _changing_keys(zone):
        if client.get_zone(zone.name, with_records=False).get("dnssec"):
            raise Conflict(_("This zone is already signed."))

        before = {key["id"] for key in client.list_cryptokeys(zone.name)}
        try:
            for keytype in ("csk",) if key_style == "csk" else ("ksk", "zsk"):
                client.create_cryptokey(zone.name, keytype=keytype, algorithm=algorithm,
                                        bits=_bits(algorithm), active=True, published=True)
            client.update_zone(zone.name, **zone_update)
            client.rectify(zone.name)
        except Exception:
            # A zone with an active key is signed, whatever failed afterwards.
            _remove_new_keys(client, zone, before)
            raise

        # Left over from an earlier signing that was undone outside dnsmanager:
        # the keys it was about no longer exist.
        _close_rollovers(zone)
        zone.dnssec_enabled = True
        zone.save(update_fields=["dnssec_enabled"])

    _refresh_mirror(zone)
    status = zone_status(zone)
    audit.record("update", "dnssec",
                 summary=_("DNSSEC enabled for %(zone)s") % {"zone": zone.display_name},
                 object_id=zone.pk, zone=zone.name,
                 after={"algorithm": algorithm, "key_style": key_style, "nsec3": nsec3})
    return status


def _refresh_mirror(zone: Zone) -> None:
    """Signing and unsigning move the serial, which the zone's pages show."""
    from apps.zones.services import refresh_zone_mirror

    try:
        refresh_zone_mirror(zone)
    except Exception:
        logger.warning("could not refresh mirror for %s", zone.name, exc_info=True)


def disable_dnssec(user, zone: Zone, *, force: bool = False) -> None:
    """Unsign a zone.

    Refused while the parent still publishes a DS, or resolvers may still hold
    one: removing the keys first makes every validating resolver treat the zone
    as forged, which looks exactly like an outage and takes the DS TTL to clear.

    ``force`` skips the wait after the DS was recorded as gone, for a DNS
    administrator who knows its TTL was shorter. It is recorded as such.
    """
    require(user, zone, AccessLevel.MANAGE)
    if force and not getattr(user, "is_dns_admin", False):
        raise PermissionDenied(
            _("Only a DNS administrator may unsign a zone before the waiting time is over."))

    client = get_client()
    with _changing_keys(zone):
        _refuse_unsigning(zone, force=force)
        for key in client.list_cryptokeys(zone.name):
            client.delete_cryptokey(zone.name, key["id"])
        client.update_zone(zone.name, dnssec=False)

        _close_rollovers(zone)
        zone.dnssec_enabled = False
        zone.save(update_fields=["dnssec_enabled"])
    _refresh_mirror(zone)
    audit.record("update", "dnssec",
                 summary=_("DNSSEC disabled for %(zone)s") % {"zone": zone.display_name},
                 object_id=zone.pk, zone=zone.name, after={"forced": force})


def _refuse_unsigning(zone: Zone, *, force: bool) -> None:
    delegation = DelegationState.objects.filter(zone=zone).first()
    if delegation and delegation.ds_published:
        raise Conflict(
            _("Remove the DS record at the registrar first, then wait for it to "
              "expire from caches. Unsigning now would make the zone fail "
              "validation everywhere.")
        )
    if zone.rollovers.filter(stage=KeyRollover.Stage.DS_SUBMITTED).exclude(
            kind=KeyRollover.Kind.ZSK).exists():
        raise Conflict(
            _("A new DS was submitted to the registrar for the key rollover in progress. "
              "Make sure the parent publishes no DS, take that rollover step back, "
              "then unsign.")
        )
    wait = max((r.cancel_wait_hours for r in zone.rollovers.filter(stage__in=_open_stages())),
               default=0)
    if wait:
        raise Conflict(
            _("Resolvers may still hold the DS that was taken back. Unsigning is possible in "
              "%(hours)d hour(s).") % {"hours": wait}
        )
    if delegation and delegation.unsign_wait_hours and not force:
        raise Conflict(
            _("Resolvers may still hold the DS that was removed. Unsigning is possible in "
              "%(hours)d hour(s).") % {"hours": delegation.unsign_wait_hours}
        )


# ─────────────────────────────────────────────────────────────────────────────
# Keys
# ─────────────────────────────────────────────────────────────────────────────

def add_key(user, zone: Zone, *, keytype: str = "zsk", algorithm: str = DEFAULT_ALGORITHM,
            bits: int | None = None, active: bool = False, published: bool = True) -> dict:
    require(user, zone, AccessLevel.MANAGE)
    if keytype not in ("ksk", "zsk", "csk"):
        raise ValidationFailed(_("Key type must be KSK, ZSK or CSK."))
    client = get_client()
    with _changing_keys(zone):
        keys = client.list_cryptokeys(zone.name)
        if not any(k.get("active") for k in keys):
            raise Conflict(_("This zone is not signed — enable DNSSEC first."))
        if active:
            new = {"id": None, "algorithm": algorithm.upper(), "active": True,
                   "published": published, "flags": 256 if keytype == "zsk" else 257}
            if _takes_over(keys, [*keys, new]):
                raise Conflict(
                    _("This key would sign the zone alone at once, and resolvers do not know "
                      "it yet. Add it published but not signing, and start signing with it "
                      "24 hours later.")
                )
            _refuse_if_chain_breaks(zone, keys, {}, added=new)
        key = client.create_cryptokey(zone.name, keytype=keytype, algorithm=algorithm,
                                      bits=_bits(algorithm, bits), active=active,
                                      published=published)
    audit.record("create", "dnssec_key",
                 summary=_("%(type)s added to %(zone)s")
                 % {"type": keytype.upper(), "zone": zone.display_name},
                 object_id=key.get("id"), zone=zone.name,
                 after={"algorithm": algorithm, "active": active, "published": published})
    return _key_view(key)


def _update_key(client, zone: Zone, key: dict, *, active: bool | None = None,
                published: bool | None = None) -> None:
    """Change a key's flags, naming both.

    PowerDNS refuses an update without ``active`` and reads a missing
    ``published`` as true — stopping a withdrawn key would publish it again.
    """
    client.update_cryptokey(
        zone.name, key["id"],
        active=bool(key.get("active")) if active is None else active,
        published=bool(key.get("published")) if published is None else published,
    )


def set_key_state(user, zone: Zone, key_id: int, *, active: bool | None = None,
                  published: bool | None = None, force: bool = False) -> dict:
    """Change whether a key signs and whether it is published.

    ``force`` lets a key take over signing alone. When a key was published is
    not known here, only that resolvers must have seen it by then.
    """
    require(user, zone, AccessLevel.MANAGE)
    client = get_client()
    with _changing_keys(zone):
        before = client.get_cryptokey(zone.name, key_id)
        if not before:
            raise NotFound(_("That key does not exist."))
        _refuse_during_rollover(zone, key_id)
        keys = client.list_cryptokeys(zone.name)
        change = {key_id: {"active": active, "published": published}}
        _refuse_if_chain_breaks(zone, keys, change)
        if active and not force and _takes_over(keys, _after(keys, change)):
            raise Conflict(
                _("This key would sign the zone alone at once. That is safe only when it has "
                  "been published for at least 24 hours, so that every resolver knows it.")
            )

        _update_key(client, zone, before, active=active, published=published)
        after = client.get_cryptokey(zone.name, key_id)
    audit.record("update", "dnssec_key",
                 summary=_("Key %(id)s changed in %(zone)s")
                 % {"id": key_id, "zone": zone.display_name},
                 object_id=key_id, zone=zone.name,
                 before=_key_view(before), after={**_key_view(after), "forced": force})
    return _key_view(after)


def delete_key(user, zone: Zone, key_id: int) -> None:
    require(user, zone, AccessLevel.MANAGE)
    client = get_client()
    with _changing_keys(zone):
        key = client.get_cryptokey(zone.name, key_id)
        if not key:
            raise NotFound(_("That key does not exist."))
        _refuse_during_rollover(zone, key_id)
        _refuse_if_chain_breaks(zone, client.list_cryptokeys(zone.name), {key_id: None})

        client.delete_cryptokey(zone.name, key_id)
    audit.record("delete", "dnssec_key",
                 summary=_("Key %(id)s removed from %(zone)s")
                 % {"id": key_id, "zone": zone.display_name},
                 object_id=key_id, zone=zone.name, before=_key_view(key))


def _refuse_during_rollover(zone: Zone, key_id: int) -> None:
    for rollover in zone.rollovers.filter(stage__in=_open_stages()):
        if key_id in (*rollover.old_key_ids, *rollover.new_key_ids):
            raise Conflict(
                _("This key is part of the rollover in progress. Finish or cancel the "
                  "rollover; its steps change the key when that is safe.")
            )


def _signers(keys: list[dict]) -> tuple[list[dict], list[dict]]:
    """``(keys signing the DNSKEY set, keys signing the zone data)``.

    PowerDNS assigns the roles from the active keys of each algorithm: with
    both kinds present the SEP keys sign the DNSKEY set and the others the
    data, and where there is only one kind, those keys do both. The key type
    it reports follows from the same rule, so it changes as keys do.
    """
    key_signers, data_signers = [], []
    for algorithm in {k.get("algorithm") for k in keys}:
        active = [k for k in keys if k.get("active") and k.get("algorithm") == algorithm]
        sep = [k for k in active if (k.get("flags") or 0) & 1]
        plain = [k for k in active if k not in sep]
        key_signers += sep or plain
        data_signers += plain or sep
    return key_signers, data_signers


def _chain_holds(keys: list[dict], ds_published: set[str]) -> bool:
    """Can a resolver get from the parent's DS to the zone data with these keys?

    Without a recorded DS, a key that could be the target of one is enough.
    """
    key_signers, data_signers = _signers(keys)
    anchors = [k for k in key_signers if k.get("published")]
    if ds_published:
        anchors = [k for k in anchors
                   if ds_published & {_normalise_ds(ds) for ds in (k.get("ds") or [])}]
    else:
        anchors = [k for k in anchors if (k.get("flags") or 0) & 1 or k.get("ds")]
    return bool(anchors) and any(k.get("published") for k in data_signers)


def _after(keys: list[dict], changes: dict[int, dict | None]) -> list[dict]:
    """The keys once ``changes`` are made: new values by key id, None deletes."""
    after = []
    for key in keys:
        change = changes.get(key["id"], {})
        if change is not None:
            after.append({**key, **{k: v for k, v in change.items() if v is not None}})
    return after


def _takes_over(keys: list[dict], after: list[dict]) -> bool:
    """Would the zone data be signed only by keys that did not sign it before?

    A resolver that holds the DNSKEY set from before a new key was published
    cannot verify such signatures.
    """
    signed_before = {k["id"] for k in _signers(keys)[1] if k.get("published")}
    signed_after = {k["id"] for k in _signers(after)[1]}
    return bool(signed_before) and not signed_before & signed_after


def _refuse_if_chain_breaks(zone: Zone, keys: list[dict], changes: dict[int, dict | None], *,
                            added: dict | None = None) -> None:
    """Refuse key changes after which the zone would no longer validate.

    ``changes`` as for :func:`_after`, ``added`` is a new key.
    A zone that does not validate as it is may be changed freely, or nobody
    could repair it.
    """
    after = _after(keys, changes) + ([added] if added else [])

    delegation = DelegationState.objects.filter(zone=zone).first()
    ds_published = {_normalise_ds(ds) for ds in delegation.ds_published} if delegation else set()
    if not _chain_holds(keys, ds_published):
        # What is recorded for the parent is out of date; the keys alone
        # still have to make sense.
        ds_published = set()
    if not _chain_holds(keys, ds_published):
        return
    if not _chain_holds(after, ds_published):
        raise Conflict(
            _("Without this key the zone would be signed but unverifiable: no other active "
              "key is one the parent's DS can vouch for. Roll the key over instead, or "
              "disable DNSSEC for the zone.")
        )

    # Resolvers keep signatures longer than the moment a key disappears. The
    # data needs a signature by a key that signed it before and stays.
    signed_before = {k["id"] for k in _signers(keys)[1] if k.get("published")}
    still_published = {k["id"] for k in after if k.get("published")}
    signed_after = {k["id"] for k in _signers(after)[1]} & still_published
    if signed_before - still_published and not signed_before & signed_after:
        raise Conflict(
            _("This key made the signatures resolvers hold right now. Stop signing with it "
              "first and remove it once those have expired, or roll it over.")
        )


def record_ds_confirmation(user, zone: Zone, *, ds_records: list[str],
                           registrar: str = "", notes: str = "") -> DelegationState:
    """Record which DS records the parent zone actually publishes."""
    require(user, zone, AccessLevel.MANAGE)
    state, _created = DelegationState.objects.get_or_create(zone=zone)
    before = list(state.ds_published)
    state.ds_published = [_normalise_ds(ds) for ds in ds_records if ds.strip()]
    if state.ds_published:
        state.ds_withdrawn_at = None
    elif before:
        state.ds_withdrawn_at = timezone.now()
    state.confirmed_at = timezone.now()
    state.confirmed_by = user
    if registrar:
        state.registrar = registrar
    if notes:
        state.notes = notes
    state.save()
    audit.record("update", "delegation",
                 summary=_("DS confirmation recorded for %(zone)s") % {"zone": zone.display_name},
                 object_id=zone.pk, zone=zone.name,
                 before={"ds_published": before}, after={"ds_published": state.ds_published})
    return state


# ─────────────────────────────────────────────────────────────────────────────
# Rollovers
# ─────────────────────────────────────────────────────────────────────────────

def _rollover_kinds(keys: list[dict]) -> list[str]:
    """The rollovers that fit the keys a zone signs with."""
    in_use = {k.get("keytype") for k in keys if k.get("active") and k.get("published")}
    return [kind for kind in ("ksk", "zsk", "csk") if kind in in_use] + (
        ["algorithm"] if in_use else [])


def start_rollover(user, zone: Zone, *, kind: str = "ksk",
                   algorithm: str | None = None) -> KeyRollover:
    """Begin a rollover by adding the new key alongside the old one.

    What the new key does at first depends on what it replaces (RFC 6781,
    section 4.1):

    * a KSK or CSK signs next to the old one from the start, so the zone
      validates through either DS while the parent changes it;
    * a ZSK is only published, so resolvers know it when it starts signing;
    * the keys of a new algorithm sign without being published, because some
      resolvers insist on signatures from every algorithm they see a key for.
    """
    require(user, zone, AccessLevel.MANAGE)
    Kind, Stage = KeyRollover.Kind, KeyRollover.Stage
    if kind not in Kind.values:
        raise ValidationFailed(_("Unknown kind of rollover."))

    with _changing_keys(zone):
        if zone.rollovers.filter(stage__in=_open_stages()).exists():
            raise Conflict(_("A rollover is already in progress for this zone."))

        client = get_client()
        keys = client.list_cryptokeys(zone.name)
        if not keys:
            raise ValidationFailed(_("This zone has no keys — enable DNSSEC first."))

        in_use = [k for k in keys if k.get("active") and k.get("published")]
        if kind == Kind.KSK and not any(k.get("keytype") == "ksk" for k in in_use):
            # A combined key is the zone's KSK as well.
            kind = Kind.CSK
        if kind == Kind.ALGORITHM:
            old_keys = _keys_for_algorithm_rollover(keys)
        else:
            old_keys = [k for k in in_use if k.get("keytype") == kind][:1]
        if not old_keys:
            if kind == Kind.ZSK and in_use:
                raise ValidationFailed(
                    _("This zone signs with one combined key. Replacing it needs a new DS at "
                      "the registrar — start a rollover of the combined key instead.")
                )
            raise ValidationFailed(_("No active key of that type to roll."))

        old_algorithm = old_keys[0].get("algorithm") or DEFAULT_ALGORITHM
        if kind == Kind.ALGORITHM:
            if algorithm not in dict(OFFERED_ALGORITHMS) or algorithm == old_algorithm:
                raise ValidationFailed(
                    _("Choose a new algorithm, different from the current %(algorithm)s.")
                    % {"algorithm": old_algorithm}
                )
        elif algorithm and algorithm != old_algorithm:
            raise ValidationFailed(
                _("A new algorithm needs an algorithm rollover: every key of the zone "
                  "changes with it.")
            )
        new_algorithm = algorithm or old_algorithm

        new_ids: list[int] = []
        try:
            for old in old_keys:
                # Only an RSA key has a size of its own to carry over.
                same_rsa = new_algorithm == old_algorithm and new_algorithm.startswith("RSA")
                new_ids.append(client.create_cryptokey(
                    zone.name, keytype=old["keytype"], algorithm=new_algorithm,
                    bits=_bits(new_algorithm, old.get("bits") if same_rsa else None),
                    active=kind != Kind.ZSK, published=kind != Kind.ALGORITHM,
                )["id"])
            client.rectify(zone.name)
        except Exception:
            _remove_new_keys(client, zone, {k["id"] for k in keys})
            raise

        old_ids = [k["id"] for k in old_keys]
        rollover = KeyRollover.objects.create(
            zone=zone, kind=kind,
            stage=Stage.SIGNATURES_ADDED if kind == Kind.ALGORITHM else Stage.NEW_KEY_PUBLISHED,
            old_key_id=old_ids[0], new_key_id=new_ids[0],
            old_zsk_id=old_ids[1] if len(old_ids) > 1 else None,
            new_zsk_id=new_ids[1] if len(new_ids) > 1 else None,
            algorithm=new_algorithm, started_by=user,
        )
    audit.record("create", "dnssec_rollover",
                 summary=_("%(kind)s rollover started for %(zone)s")
                 % {"kind": str(kind).upper(), "zone": zone.display_name},
                 object_id=rollover.pk, zone=zone.name,
                 after={"old_keys": old_ids, "new_keys": new_ids, "algorithm": new_algorithm})
    return rollover


def _keys_for_algorithm_rollover(keys: list[dict]) -> list[dict]:
    """Every key of the zone, KSK first: the old algorithm has to go as a whole."""
    present = [k for k in keys if k.get("active") or k.get("published")]
    in_use = [k for k in present if k.get("active") and k.get("published")]
    roles = sorted(k.get("keytype") for k in in_use)
    if len(present) != len(in_use) or roles not in (["csk"], ["ksk", "zsk"]):
        raise ValidationFailed(
            _("An algorithm rollover replaces every key. It needs a zone with exactly one "
              "combined key or one KSK/ZSK pair — remove the keys that are not needed first.")
        )
    return sorted(in_use, key=lambda k: k.get("keytype"))


def rollover_next_step(rollover: KeyRollover) -> dict:
    """Describe the next step and whether it may be taken yet."""
    Kind, Stage = KeyRollover.Kind, KeyRollover.Stage
    waited = timezone.now() - rollover.stage_entered_at

    withdraw = {
        "action": "retire",
        "label": _("Withdraw the old key"),
        "explanation": _(
            "Once no resolver can still be relying on the old key, it is no "
            "longer needed and can be withdrawn."
        ),
        "wait": DS_TTL_WAIT,
    }
    steps = {
        Stage.SIGNATURES_ADDED: {
            "action": "publish",
            "label": _("Publish the new keys"),
            "explanation": _(
                "The zone carries signatures of both algorithms. Once resolvers hold "
                "no data without the new ones, the new keys can be published."
            ),
            "wait": PROPAGATION_WAIT,
        },
        Stage.NEW_KEY_PUBLISHED: {
            "action": "ds_submitted",
            "label": _("Submit the new DS to the registrar"),
            "explanation": _(
                "The new key is published and signs alongside the old one. Give "
                "resolvers time to see it, then replace the old DS at the parent "
                "zone with the new one."
            ),
            "wait": PROPAGATION_WAIT,
        },
        Stage.DS_SUBMITTED: {
            "action": "ds_confirmed",
            "label": _("Confirm the new DS is visible in the parent"),
            "explanation": _(
                "Check the parent zone (dig DS at the parent's nameserver). "
                "Confirm only once you see the new DS there and the old one is "
                "gone — not once the registrar form said 'saved'."
            ),
            "wait": timedelta(0),
        },
        Stage.DS_CONFIRMED: withdraw,
        Stage.NEW_KEY_ACTIVE: withdraw,
        Stage.OLD_KEY_RETIRED: {
            "action": "complete",
            "label": _("Finish the rollover"),
            "explanation": _("Remove the old key and close the rollover."),
            # The signatures of a withdrawn algorithm stay until no resolver
            # holds its key any more, the reverse of how they were added.
            "wait": PROPAGATION_WAIT if rollover.kind == Kind.ALGORITHM else timedelta(0),
        },
    }
    if rollover.kind == Kind.ZSK:
        # The parent knows nothing about a ZSK, so there is no DS to change.
        for stage in (Stage.NEW_KEY_PUBLISHED, Stage.DS_SUBMITTED, Stage.DS_CONFIRMED):
            steps[stage] = {
                "action": "activate",
                "label": _("Start signing with the new key"),
                "explanation": _(
                    "Once resolvers have seen the new key, it can take over signing. "
                    "The old key stays published for now. The registrar is not involved."
                ),
                "wait": PROPAGATION_WAIT,
            }

    step = steps.get(rollover.stage)
    if not step:
        return {"action": None, "ready": False, "label": _("Rollover finished")}

    ready = waited >= step["wait"]
    remaining = step["wait"] - waited
    return {
        **step,
        "ready": ready,
        "wait_hours": int(step["wait"].total_seconds() // 3600),
        "remaining_hours": max(0, math.ceil(remaining.total_seconds() / 3600)),
    }


def rollover_back_step(rollover: KeyRollover) -> dict | None:
    """The step that can be taken back, as the way to a safe cancellation."""
    Kind, Stage = KeyRollover.Kind, KeyRollover.Stage
    if rollover.kind == Kind.ZSK:
        return None
    if rollover.stage == Stage.DS_SUBMITTED:
        return {
            "action": "ds_withdrawn",
            "label": _("The new DS will not be published"),
            "explanation": _(
                "Use this if the registrar refused the new DS, or if you had it removed "
                "again. The parent must publish the old DS and not the new one. The "
                "rollover can be cancelled once the new DS has expired from caches."
            ),
            "stage": Stage.NEW_KEY_PUBLISHED,
            "wait": DS_TTL_WAIT,
        }
    # Not while a DS that was taken back may be cached: a resolver holding only
    # that one needs the new key to stay published.
    if (rollover.stage == Stage.NEW_KEY_PUBLISHED and rollover.kind == Kind.ALGORITHM
            and not rollover.cancel_wait_hours):
        return {
            "action": "unpublish",
            "label": _("Withdraw the new keys again"),
            "explanation": _(
                "The new keys are no longer published but keep signing until resolvers "
                "have forgotten them. After that the rollover can be cancelled."
            ),
            "stage": Stage.SIGNATURES_ADDED,
            "wait": PROPAGATION_WAIT,
        }
    return None


def advance_rollover(user, rollover: KeyRollover, action: str, *,
                     force: bool = False) -> KeyRollover:
    """Take the next rollover step.

    ``force`` skips the waiting period. It exists because an operator who
    knows the real TTLs may legitimately be ahead of our conservative
    defaults — and it is recorded in the audit log as such.
    """
    zone = rollover.zone
    require(user, zone, AccessLevel.MANAGE)

    with _changing_keys(zone):
        rollover = KeyRollover.objects.select_for_update().get(pk=rollover.pk)
        if not rollover.is_active:
            raise Conflict(_("This rollover is finished."))

        client = get_client()
        back = rollover_back_step(rollover)
        if back and back["action"] == action:
            _step_back(client, zone, rollover, back)
        else:
            step = rollover_next_step(rollover)
            if step["action"] != action:
                raise ValidationFailed(
                    _("The next step is '%(expected)s'.") % {"expected": step.get("label", "")}
                )
            if not step["ready"] and not force:
                raise ValidationFailed(
                    _("Too early: wait another %(hours)d hour(s), or override if you know "
                      "the published TTLs are shorter.") % {"hours": step["remaining_hours"]}
                )
            if _restore_new_keys(client, zone, rollover):
                # Whatever the wait was for has only begun now.
                action = "keys_restored"
            else:
                _take_step(user, client, zone, rollover, action)

        rollover.stage_entered_at = timezone.now()
        rollover.save(update_fields=["stage", "stage_entered_at", "completed_at", "cancel_after"])
    audit.record("update", "dnssec_rollover",
                 summary=_("Rollover step '%(action)s' for %(zone)s")
                 % {"action": action, "zone": zone.display_name},
                 object_id=rollover.pk, zone=zone.name,
                 after={"stage": rollover.stage, "forced": force})
    return rollover


def _keys_by_id(client, zone: Zone, key_ids: list[int]) -> list[dict]:
    """Those of the keys that (still) exist."""
    return [k for k in client.list_cryptokeys(zone.name) if k["id"] in key_ids]


def _step_back(client, zone: Zone, rollover: KeyRollover, back: dict) -> None:
    if back["action"] == "unpublish":
        for key in _keys_by_id(client, zone, rollover.new_key_ids):
            _update_key(client, zone, key, published=False)
        client.rectify(zone.name)
    rollover.stage = back["stage"]
    rollover.cancel_after = max(timezone.now() + back["wait"],
                                rollover.cancel_after or timezone.now())


def _restore_new_keys(client, zone: Zone, rollover: KeyRollover) -> bool:
    """Put the new keys into the state their stage relies on, if they are not.

    Keys can be changed behind dnsmanager's back. Going on regardless would
    hand the zone over to a key that does not sign. Returns whether anything
    had to be changed.
    """
    Kind, Stage = KeyRollover.Kind, KeyRollover.Stage
    keys = _keys_by_id(client, zone, rollover.new_key_ids)
    if len(keys) < len(rollover.new_key_ids):
        raise Conflict(
            _("The new key no longer exists. Cancel this rollover and start another one.")
        )
    signs = rollover.kind != Kind.ZSK or rollover.stage in (Stage.NEW_KEY_ACTIVE,
                                                            Stage.OLD_KEY_RETIRED)
    published = rollover.stage != Stage.SIGNATURES_ADDED
    changed = False
    for key in keys:
        if (signs and not key.get("active")) or (published and not key.get("published")):
            _update_key(client, zone, key, active=signs or None, published=published or None)
            changed = True
    if changed:
        client.rectify(zone.name)
    return changed


def _take_step(user, client, zone: Zone, rollover: KeyRollover, action: str) -> None:
    Kind, Stage = KeyRollover.Kind, KeyRollover.Stage
    keys = client.list_cryptokeys(zone.name)
    # An old key that is already gone counts as withdrawn.
    old_keys = [k for k in keys if k["id"] in rollover.old_key_ids]
    new_keys = [k for k in keys if k["id"] in rollover.new_key_ids]
    old_ids = [k["id"] for k in old_keys]

    if action == "publish":
        for key in new_keys:
            _update_key(client, zone, key, published=True)
        rollover.stage = Stage.NEW_KEY_PUBLISHED
    elif action == "ds_submitted":
        rollover.stage = Stage.DS_SUBMITTED
        rollover.cancel_after = None
    elif action == "ds_confirmed":
        _record_rolled_ds(user, zone, rollover, keys)
        rollover.stage = Stage.DS_CONFIRMED
    elif action == "activate":
        started = [{**k, "active": True} if k in new_keys else k for k in keys]
        stopped = {"active": False}
        _refuse_if_chain_breaks(zone, started, dict.fromkeys(old_ids, stopped))
        # The new key first: a moment without any ZSK would turn the KSK
        # into a combined key.
        for key in new_keys:
            _update_key(client, zone, key, active=True)
        for key in old_keys:
            _update_key(client, zone, key, **stopped)
        rollover.stage = Stage.NEW_KEY_ACTIVE
    elif action == "retire":
        # A withdrawn algorithm goes on signing until its key has left the
        # caches; a key of the same algorithm is simply no longer needed.
        change = {"published": False,
                  "active": None if rollover.kind == Kind.ALGORITHM else False}
        _require_recorded_ds(zone, rollover, new_keys)
        _refuse_if_chain_breaks(zone, keys, dict.fromkeys(old_ids, change))
        for key in old_keys:
            _update_key(client, zone, key, **change)
        rollover.stage = Stage.OLD_KEY_RETIRED
    elif action == "complete":
        _refuse_if_chain_breaks(zone, keys, dict.fromkeys(old_ids))
        for key_id in old_ids:
            client.delete_cryptokey(zone.name, key_id)
        rollover.stage = Stage.COMPLETED
        rollover.completed_at = timezone.now()
    else:
        raise ValidationFailed(_("Unknown rollover step."))

    if action not in ("ds_submitted", "ds_confirmed"):
        client.rectify(zone.name)


def _require_recorded_ds(zone: Zone, rollover: KeyRollover, new_keys: list[dict]) -> None:
    """Say what is missing when the recorded DS is not one of the new keys'.

    Either the parent still has the old one, or the rollover passed this point
    with a version that did not record the change.
    """
    state = DelegationState.objects.filter(zone=zone).first()
    recorded = {_normalise_ds(ds) for ds in state.ds_published} if state else set()
    new = {_normalise_ds(ds) for key in new_keys for ds in (key.get("ds") or [])}
    if rollover.kind != KeyRollover.Kind.ZSK and recorded and not recorded & new:
        raise Conflict(
            _("The DS recorded for this zone is not the new key's. Look at the parent zone: "
              "if it publishes the new DS, enter that under “Record delegation state” on this "
              "page and repeat this step. If it does not, the old key is still needed.")
        )


def _record_rolled_ds(user, zone: Zone, rollover: KeyRollover, keys: list[dict]) -> None:
    """Record that the parent now publishes the DS of the new key."""
    state = DelegationState.objects.filter(zone=zone).first()
    recorded = {_normalise_ds(ds) for ds in state.ds_published} if state else set()
    by_key = {k["id"]: {_normalise_ds(ds) for ds in (k.get("ds") or [])} for k in keys}

    new = set().union(*(by_key.get(i, set()) for i in rollover.new_key_ids))
    # PowerDNS offers every digest type; the parent usually holds just one.
    digest_types = {ds.split()[2] for ds in recorded if len(ds.split()) > 2}
    new = {ds for ds in new if ds.split()[2] in digest_types} or new
    # A DS of a key that has nothing to do with this rollover stays.
    others = set().union(*(ds for key_id, ds in by_key.items()
                           if key_id not in (*rollover.old_key_ids, *rollover.new_key_ids)))
    record_ds_confirmation(user, zone, ds_records=sorted(new | (recorded & others)))


def cancel_rollover(user, rollover: KeyRollover) -> KeyRollover:
    """Abandon a rollover and remove the new keys."""
    zone = rollover.zone
    require(user, zone, AccessLevel.MANAGE)

    with _changing_keys(zone):
        rollover = KeyRollover.objects.select_for_update().get(pk=rollover.pk)
        if not rollover.is_active:
            raise Conflict(_("This rollover is finished."))

        client = get_client()
        keys = client.list_cryptokeys(zone.name)
        remaining = [k["id"] for k in keys if k["id"] in rollover.new_key_ids]
        # With a new key gone the rollover cannot go on, so it may always be
        # closed; the check below still protects the zone.
        complete = len(remaining) == len(rollover.new_key_ids)
        if complete and not rollover.can_cancel:
            if rollover.cancel_wait_hours:
                raise Conflict(
                    _("Resolvers may still rely on the new key. Cancelling is possible in "
                      "%(hours)d hour(s).") % {"hours": rollover.cancel_wait_hours}
                )
            back = rollover_back_step(rollover)
            if back:
                raise Conflict(
                    _("The rollover cannot be cancelled at this stage. Take the last step "
                      "back first: '%(step)s'.") % {"step": back["label"]}
                )
            raise Conflict(
                _("Resolvers already rely on the new key. Finish the rollover instead — "
                  "going back now would make the zone fail validation.")
            )
        _refuse_if_chain_breaks(zone, keys, dict.fromkeys(remaining))
        for key_id in remaining:
            client.delete_cryptokey(zone.name, key_id)
        if remaining:
            client.rectify(zone.name)
        _mark_cancelled(rollover)
    return rollover


def _mark_cancelled(rollover: KeyRollover) -> None:
    zone = rollover.zone
    rollover.stage = KeyRollover.Stage.CANCELLED
    rollover.completed_at = timezone.now()
    rollover.save(update_fields=["stage", "completed_at"])
    audit.record("update", "dnssec_rollover",
                 summary=_("Rollover cancelled for %(zone)s") % {"zone": zone.display_name},
                 object_id=rollover.pk, zone=zone.name)


def _close_rollovers(zone: Zone) -> None:
    """Close rollovers whose keys are gone because the zone was unsigned."""
    for rollover in zone.rollovers.filter(stage__in=_open_stages()):
        _mark_cancelled(rollover)


def _open_stages() -> list[str]:
    return [s for s in KeyRollover.Stage.values
            if s not in (KeyRollover.Stage.COMPLETED, KeyRollover.Stage.CANCELLED)]
