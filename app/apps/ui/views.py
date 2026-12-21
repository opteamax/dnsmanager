"""The operator interface.

Server-rendered, with HTMX for the parts that would otherwise need a page
reload — chiefly the record editor, which swaps its fields when the type
changes. Every view delegates to the same service layer the API uses; none of
them talk to PowerDNS directly.
"""

from __future__ import annotations

import logging

from django.contrib import messages
from django.contrib.auth.decorators import login_required, user_passes_test
from django.core.paginator import Paginator
from django.db import transaction
from django.db.models import Count, Q
from django.http import Http404, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from django.utils.translation import gettext as _
from django.views.decorators.http import require_http_methods

from apps.accounts.forms import GroupForm, UserForm
from apps.accounts.models import Group, GroupMembership, User
from apps.accounts.permissions import require_may_manage
from apps.core import audit as audit_log
from apps.core.exceptions import DnsManagerError, public_error
from apps.core.http import safe_next
from apps.core.models import AuditEntry, Branding
from apps.dnssec import service as dnssec_service
from apps.dnssec.models import KeyRollover
from apps.records import ptr as ptr_service
from apps.records import schedule as schedule_service
from apps.records import service as record_service
from apps.records.reverse import describe_block
from apps.records.types import category_groups, get_type, types_for_zone
from apps.ui import forms as ui_forms
from apps.zones import archive, importer
from apps.zones import services as zone_services
from apps.zones.models import (
    AccessLevel,
    ChangeRequest,
    Nameserver,
    NameserverSet,
    Zone,
    ZoneImport,
    ZoneImportBatch,
    work_lease,
)
from apps.zones.permissions import (
    can_edit_record_type,
    get_zone,
    has_level,
    held_levels,
    pending_review_zones,
    visible_zones,
)

logger = logging.getLogger(__name__)

admin_required = user_passes_test(lambda u: u.is_authenticated and u.is_dns_admin)


def _zone_for(user, zone_id: int, level: str = AccessLevel.READ) -> Zone:
    return get_zone(user, zone_id, level)


def _reviewable_zones(user):
    """Zones whose change requests the user decides. For an administrator all of
    them: a request stays open when its zone stops requiring approval."""
    return visible_zones(user) if user.is_dns_admin else pending_review_zones(user)


def _error_text(request, exc: DnsManagerError) -> str:
    """What this user may read about an error.

    A DNS administrator has to fix the backend and needs its own words.
    Everybody else gets a reference to the log: those words can hold internal
    addresses and response bodies.
    """
    if request.user.is_dns_admin:
        return str(exc)
    return public_error(exc, request.path)


def _handle_errors(request, func, *args, **kwargs):
    """Run a service call, turning its errors into flash messages."""
    try:
        return func(*args, **kwargs), True
    except DnsManagerError as exc:
        messages.error(request, _error_text(request, exc))
        return None, False


# ─────────────────────────────────────────────────────────────────────────────
# Zones
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def zone_list(request):
    search = request.GET.get("q", "").strip()
    kind = request.GET.get("kind", "forward")

    zones = visible_zones(request.user)
    if search:
        zones = zones.filter(name__icontains=search.lower())
    if kind == "forward":
        zones = zones.filter(is_reverse=False)
    elif kind == "reverse":
        zones = zones.filter(is_reverse=True)

    paginator = Paginator(zones.order_by("name"), 50)
    page = paginator.get_page(request.GET.get("page"))

    return render(request, "ui/zone_list.html", {
        "page": page,
        "search": search,
        "kind": kind,
        "pending_count": ChangeRequest.objects.filter(
            state=ChangeRequest.State.PENDING,
            zone__in=_reviewable_zones(request.user),
        ).count(),
        "active": "zones",
    })


@login_required
def zone_detail(request, zone_id: int):
    zone = _zone_for(request.user, zone_id)
    search = request.GET.get("q", "").strip()
    rtype = request.GET.get("type", "").strip()

    try:
        records = schedule_service.annotate(
            zone, record_service.list_records(zone, search=search, rtype=rtype))
        backend_error = ""
    except DnsManagerError as exc:
        records = []
        backend_error = _error_text(request, exc)

    levels = held_levels(request.user, zone)
    history = request.GET.get("history") == "1"
    return render(request, "ui/zone_detail.html", {
        "schedules": schedule_service.list_schedules(zone, history=history),
        "history": history,
        "zone": zone,
        "records": records,
        "search": search,
        "type_filter": rtype,
        "types_present": sorted({r["type"] for r in records}),
        "can_edit": AccessLevel.EDIT in levels,
        "can_manage": AccessLevel.MANAGE in levels,
        "backend_error": backend_error,
        "pending": zone.change_requests.filter(state=ChangeRequest.State.PENDING).count(),
        "active": "zones",
    })


@login_required
@admin_required
@require_http_methods(["GET", "POST"])
def zone_create(request):
    form = ui_forms.ZoneForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        zone, ok = _handle_errors(
            request, zone_services.create_zone, request.user, form.cleaned_data["name"],
            nameservers=form.cleaned_data["nameservers"],
            nameserver_set=form.cleaned_data["nameserver_set"],
            description=form.cleaned_data["description"],
            approval_required=form.cleaned_data["approval_required"],
        )
        if ok:
            messages.success(request, _("Zone %(zone)s created.") % {"zone": zone.display_name})
            return redirect("ui:zone_detail", zone_id=zone.pk)

    return render(request, "ui/zone_form.html", {"form": form, "active": "zones"})


@login_required
@require_http_methods(["POST"])
def zone_delete(request, zone_id: int):
    zone = _zone_for(request.user, zone_id, AccessLevel.MANAGE)
    name = zone.display_name
    secondaries, ok = _handle_errors(request, zone_services.delete_zone, request.user, zone)
    if ok:
        messages.success(request, _("Zone %(zone)s deleted.") % {"zone": name})
        for left in zone_services.left_behind(secondaries):
            messages.warning(request, left)
        return redirect("ui:zone_list")
    return redirect("ui:zone_detail", zone_id=zone_id)


@login_required
@require_http_methods(["GET", "POST"])
def zone_settings(request, zone_id: int):
    zone = _zone_for(request.user, zone_id, AccessLevel.MANAGE)

    # Bound to its own submission only. Any other lacks its fields, which would
    # show every switch as off, one click away from being stored like that.
    saving = request.method == "POST" and request.POST.get("action") == "settings"
    settings_form = ui_forms.ZoneSettingsForm(request.POST if saving else None, instance=zone)
    assignment_form = ui_forms.AssignmentForm()

    if saving:
        if settings_form.is_valid():
            # Validating a ModelForm writes the submitted values onto its
            # instance, so `zone` already looks exactly like the desired
            # state. update_zone_settings decides what to change by comparing
            # against the stored zone — handed this instance it would find no
            # difference and save nothing, while still reporting success.
            # Hence a fresh copy from the database.
            stored = Zone.objects.get(pk=zone.pk)
            _result, ok = _handle_errors(
                request, zone_services.update_zone_settings, request.user, stored,
                approval_required=settings_form.cleaned_data["approval_required"],
                ipam_sync_enabled=settings_form.cleaned_data["ipam_sync_enabled"],
                # The page shows these switches to administrators only. From anyone
                # else their absence is not a wish to turn them off.
                acme_without_approval=(settings_form.cleaned_data["acme_without_approval"]
                                       if request.user.is_dns_admin else None),
                lua_records_enabled=(settings_form.cleaned_data["lua_records_enabled"]
                                     if request.user.is_dns_admin else None),
                description=settings_form.cleaned_data["description"],
                nameserver_set=settings_form.cleaned_data["nameserver_set"],
                update_ns_records=settings_form.cleaned_data["update_ns_records"],
            )
            if ok:
                messages.success(request, _("Settings saved."))
                return redirect("ui:zone_settings", zone_id=zone.pk)

    if request.method == "POST" and request.POST.get("action") == "assign":
        assignment_form = ui_forms.AssignmentForm(request.POST)
        if assignment_form.is_valid():
            target = assignment_form.cleaned_data["target"]
            kind, _sep, pk = target.partition(":")
            group = Group.objects.filter(pk=pk).first() if kind == "g" else None
            user = User.objects.filter(pk=pk).first() if kind == "u" else None
            _result, ok = _handle_errors(request, zone_services.assign, request.user, zone,
                                         group=group, target_user=user,
                                         level=assignment_form.cleaned_data["level"])
            if ok:
                messages.success(request, _("Access granted."))
                return redirect("ui:zone_settings", zone_id=zone.pk)

    try:
        transfer = zone_services.get_transfer_settings(zone)
    except DnsManagerError as exc:
        # No form at all: an empty one looks like "nothing is set", and saving
        # it would delete what could not be read.
        transfer_form = None
        messages.warning(request, _error_text(request, exc))
    else:
        transfer_form = ui_forms.TransferSettingsForm(initial={
            "also_notify": "\n".join(transfer.get("also_notify", [])),
            "allow_axfr_from": "\n".join(transfer.get("allow_axfr_from", [])),
            "tsig_allow_axfr": "\n".join(transfer.get("tsig_allow_axfr", [])),
        })

    return render(request, "ui/zone_settings.html", {
        "zone": zone,
        "form": settings_form,
        "assignment_form": assignment_form,
        "transfer_form": transfer_form,
        "assignments": zone.assignments.select_related("group", "user"),
        "active": "zones",
    })


@login_required
@require_http_methods(["POST"])
def zone_transfer_save(request, zone_id: int):
    zone = _zone_for(request.user, zone_id, AccessLevel.MANAGE)
    form = ui_forms.TransferSettingsForm(request.POST)
    if form.is_valid():
        _result, ok = _handle_errors(
            request, zone_services.update_transfer_settings, request.user, zone,
            also_notify=form.cleaned_data["also_notify"].splitlines(),
            allow_axfr_from=form.cleaned_data["allow_axfr_from"].splitlines(),
            tsig_allow_axfr=form.cleaned_data["tsig_allow_axfr"].splitlines(),
        )
        if ok:
            messages.success(request, _("Transfer settings saved."))
    else:
        messages.error(request, _("The transfer settings could not be read. Nothing was saved."))
    return redirect("ui:zone_settings", zone_id=zone.pk)


@login_required
@require_http_methods(["POST"])
def zone_notify(request, zone_id: int):
    zone = _zone_for(request.user, zone_id, AccessLevel.MANAGE)
    _result, ok = _handle_errors(request, zone_services.notify_secondaries, request.user, zone)
    if ok:
        messages.success(request, _("NOTIFY sent to the zone's secondaries."))
    return redirect("ui:zone_detail", zone_id=zone.pk)


@login_required
@require_http_methods(["POST"])
def zone_unassign(request, zone_id: int, assignment_id: int):
    zone = _zone_for(request.user, zone_id, AccessLevel.MANAGE)
    _result, ok = _handle_errors(request, zone_services.unassign, request.user, zone,
                                 assignment_id)
    if ok:
        messages.success(request, _("Access removed."))
    return redirect("ui:zone_settings", zone_id=zone.pk)


@login_required
def zone_export(request, zone_id: int):
    zone = _zone_for(request.user, zone_id)
    content = zone_services.export_zonefile(request.user, zone)
    response = HttpResponse(content, content_type="text/plain; charset=utf-8")
    # Classless reverse zones have a slash in their name.
    filename = zone.display_name.replace("/", "-")
    response["Content-Disposition"] = f'attachment; filename="{filename}.zone"'
    return response


# ─────────────────────────────────────────────────────────────────────────────
# Records
# ─────────────────────────────────────────────────────────────────────────────

@login_required
@require_http_methods(["GET", "POST"])
def record_create(request, zone_id: int):
    zone = _zone_for(request.user, zone_id, AccessLevel.EDIT)
    available = types_for_zone(is_reverse=zone.is_reverse,
                               lua_enabled=zone.lua_records_enabled)
    rtype = (request.GET.get("type") or request.POST.get("type")
             or ("PTR" if zone.is_reverse else "A")).upper()
    if rtype not in {t.name for t in available}:
        rtype = available[0].name

    form = ui_forms.RecordForm(request.POST or None, record_type=rtype, zone=zone)

    if request.method == "POST" and form.is_valid():
        result, ok = _handle_errors(
            request, record_service.add_record, request.user, zone,
            name=form.cleaned_data["name"], rtype=rtype, ttl=form.cleaned_data["ttl"],
            # Empty keeps the comment of a set that exists already.
            values=form.values(), comment=form.cleaned_data["comment"] or None,
            window=form.window(),
        )
        if ok:
            _flash_result(request, result)
            return redirect("ui:zone_detail", zone_id=zone.pk)

    return render(request, "ui/record_form.html", {
        "zone": zone,
        "form": form,
        "record_type": get_type(rtype),
        "type_groups": category_groups(available),
        "selected_type": rtype,
        "ttl_choices": ui_forms.TTL_CHOICES,
        "is_new": True,
        "active": "zones",
    })


@login_required
@require_http_methods(["GET", "POST"])
def record_edit(request, zone_id: int, record_ref: str):
    zone = _zone_for(request.user, zone_id, AccessLevel.EDIT)
    name, rtype, content = record_service.parse_record_id(record_ref)
    record_type = get_type(rtype)

    if request.method == "POST":
        form = ui_forms.RecordForm(request.POST, record_type=record_type, zone=zone)
        if form.is_valid():
            result, ok = _handle_errors(
                request, record_service.update_record, request.user, zone, record_ref,
                ttl=form.cleaned_data["ttl"], values=form.values(),
                name=form.cleaned_data["name"], comment=form.new_comment,
                window=form.window(),
            )
            if ok:
                _flash_result(request, result)
                return redirect("ui:zone_detail", zone_id=zone.pk)
    else:
        rrset = record_service.get_rrset(zone, name, rtype)
        initial = {
            "name": record_service.relative_name(name, zone.name),
            "ttl": (rrset or {}).get("ttl", 3600),
            "comment": ((rrset or {}).get("comments") or [{}])[0].get("content", ""),
        }
        initial.update({f"f_{key}": value
                        for key, value in record_type.parse(content).items()})
        form = ui_forms.RecordForm(initial=initial, record_type=record_type, zone=zone)
        if rrset:
            form.show_served_ttl(record_service.served(rrset))

    return render(request, "ui/record_form.html", {
        "zone": zone,
        "form": form,
        "record_type": record_type,
        "selected_type": rtype,
        "record_ref": record_ref,
        "ttl_choices": ui_forms.TTL_CHOICES,
        "is_new": False,
        "active": "zones",
    })


@login_required
@require_http_methods(["POST"])
def record_delete(request, zone_id: int, record_ref: str):
    zone = _zone_for(request.user, zone_id, AccessLevel.EDIT)
    result, ok = _handle_errors(request, record_service.delete_record, request.user, zone,
                                record_ref)
    if ok:
        _flash_result(request, result, deleted=True)
    return redirect("ui:zone_detail", zone_id=zone.pk)


@login_required
@require_http_methods(["GET", "POST"])
def record_schedule(request, zone_id: int, record_ref: str):
    """Limit a live record in time, or replace it at a set time."""
    zone = _zone_for(request.user, zone_id, AccessLevel.EDIT)
    _name, rtype, content = record_service.parse_record_id(record_ref)
    row = next((r for r in schedule_service.annotate(zone, record_service.list_records(zone))
                if r["id"] == record_ref), None)
    if row is None:
        messages.error(request, _("That record no longer exists — it may have been changed "
                                  "meanwhile."))
        return redirect("ui:zone_detail", zone_id=zone.pk)

    types = [t.name for t in types_for_zone(is_reverse=zone.is_reverse,
                                            lua_enabled=zone.lua_records_enabled)]
    replacing = request.POST.get("action") == "replace"
    expiry = ui_forms.WindowForm(request.POST if request.method == "POST" and not replacing
                                 else None)
    del expiry.fields["active_from"]  # a live record has started already
    replacement = ui_forms.ReplacementForm(request.POST if replacing else None, types=types,
                                           initial={"type": rtype, "content": content})
    form = replacement if replacing else expiry
    if request.method == "POST" and form.is_valid():
        if replacing:
            result, ok = _handle_errors(
                request, record_service.update_record, request.user, zone, record_ref,
                rtype=form.cleaned_data["type"], content=form.cleaned_data["content"],
                window={"active_from": form.cleaned_data["active_from"]})
        else:
            result, ok = _handle_errors(request, schedule_service.set_expiry, request.user, zone,
                                        record_ref, form.window())
        if ok:
            _flash_result(request, result)
            return redirect("ui:zone_detail", zone_id=zone.pk)

    return render(request, "ui/record_schedule.html", {
        "zone": zone,
        "record": row,
        "expiry": expiry,
        "replacement": replacement,
        "active": "zones",
    })


@login_required
@require_http_methods(["POST"])
def schedule_cancel(request, zone_id: int, schedule_id: int):
    zone = _zone_for(request.user, zone_id, AccessLevel.EDIT)
    result, ok = _handle_errors(request, schedule_service.cancel, request.user, zone, schedule_id,
                                seen=request.POST.get("state", ""))
    if ok:
        if result.get("applied") is False:
            _flash_result(request, result)
        else:
            messages.success(request, _("Schedule withdrawn."))
    return redirect("ui:zone_detail", zone_id=zone.pk)


@login_required
def record_fields(request, zone_id: int):
    """HTMX partial: the fields for the record type just chosen."""
    zone = _zone_for(request.user, zone_id, AccessLevel.EDIT)
    rtype = (request.GET.get("type") or "A").upper()
    form = ui_forms.RecordForm(record_type=rtype, zone=zone)
    return render(request, "ui/partials/record_fields.html", {
        "form": form,
        "record_type": get_type(rtype),
        "zone": zone,
        # Only the live swap replaces the explanation panel; the full-page
        # render already has it.
        "swap_info": True,
    })


def _flash_result(request, result, *, deleted: bool = False) -> None:
    if result is None:
        return
    if result.get("scheduled"):
        messages.success(request, _("Scheduled. It is listed under scheduled records."))
    elif result.get("applied") is False:
        messages.info(request, _(
            "This zone requires approval — your change is queued for review."
        ))
    elif deleted and not result.get("deleted", True):
        messages.info(request, _("That record was already gone."))
    else:
        messages.success(request, _("Change applied."))


# ─────────────────────────────────────────────────────────────────────────────
# Reverse DNS
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def reverse_list(request):
    zones = visible_zones(request.user).filter(is_reverse=True).order_by("name")
    return render(request, "ui/reverse_list.html", {
        "zones": [{"zone": zone, "covers": describe_block(zone.name)} for zone in zones],
        "form": ui_forms.PtrForm(),
        "active": "reverse",
    })


@login_required
def reverse_zone(request, zone_id: int):
    zone = _zone_for(request.user, zone_id)
    if not zone.is_reverse:
        return redirect("ui:zone_detail", zone_id=zone.pk)

    try:
        records = ptr_service.list_ptr_records(request.user, zone)
        backend_error = ""
    except DnsManagerError as exc:
        records = []
        backend_error = _error_text(request, exc)

    return render(request, "ui/reverse_zone.html", {
        "zone": zone,
        # NOT "block": inside a {% block %} Django puts its own BlockNode into
        # the context under that name and it wins, so the page renders the
        # repr of a template node where the prefix should be.
        "covers": describe_block(zone.name),
        "records": records,
        "form": ui_forms.PtrForm(),
        "can_edit": has_level(request.user, zone, AccessLevel.EDIT),
        "backend_error": backend_error,
        "active": "reverse",
    })


@login_required
@require_http_methods(["POST"])
def ptr_save(request):
    form = ui_forms.PtrForm(request.POST)
    next_url = safe_next(request, request.POST.get("next"), reverse("ui:reverse_list"))
    if not form.is_valid():
        messages.error(request, _("Check the address and host name."))
        return redirect(next_url)

    result, ok = _handle_errors(
        request, ptr_service.set_ptr, request.user,
        form.cleaned_data["address"], form.cleaned_data["hostname"],
        ttl=form.cleaned_data["ttl"],
        create_forward=form.cleaned_data["create_forward"],
        force=form.cleaned_data["force"],
    )
    if ok:
        result = result or {}
        forward = result.get("forward") or {}
        zone_name = result.get("zone_display", "")

        if result.get("applied") is False:
            messages.info(request, _("Queued for approval."))
        elif result.get("unchanged"):
            messages.info(request, _("%(address)s already pointed at %(host)s in %(zone)s.")
                          % {"address": form.cleaned_data["address"],
                             "host": form.cleaned_data["hostname"], "zone": zone_name})
        elif forward.get("status") == "created":
            messages.success(request, _(
                "PTR set in %(zone)s, and the forward record was created."
            ) % {"zone": zone_name})
        else:
            # Naming the zone matters: the PTR goes into the most specific
            # reverse zone covering the address, which is not necessarily the
            # one the operator was looking at.
            messages.success(request, _("PTR set in %(zone)s.") % {"zone": zone_name})
        if forward.get("status") == "queued":
            messages.warning(request, forward.get("detail", ""))

        # Land on the zone the record went into. Submitting from the overview
        # used to redirect back to it — and that page lists zones, not
        # records, so a PTR that had just been created was nowhere to be seen.
        if result.get("zone_id") and next_url == reverse("ui:reverse_list"):
            return redirect("ui:reverse_zone", zone_id=result["zone_id"])
    return redirect(next_url)


@login_required
@require_http_methods(["POST"])
def ptr_delete(request):
    address = request.POST.get("address", "")
    next_url = safe_next(request, request.POST.get("next"), reverse("ui:reverse_list"))
    result, ok = _handle_errors(request, ptr_service.delete_ptr, request.user, address)
    if ok:
        if result.get("applied") is False:
            messages.info(request, _("Queued for approval."))
        elif not result.get("deleted", True):
            messages.info(request, _("That record was already gone."))
        else:
            messages.success(request, _("PTR removed."))
    return redirect(next_url)


# ─────────────────────────────────────────────────────────────────────────────
# DNSSEC
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def dnssec_view(request, zone_id: int):
    zone = _zone_for(request.user, zone_id)
    try:
        status = dnssec_service.zone_status(zone)
        backend_error = ""
    except DnsManagerError as exc:
        status = {"enabled": False, "keys": [], "ds_records": []}
        backend_error = _error_text(request, exc)

    rollover = status.get("active_rollover")
    return render(request, "ui/dnssec.html", {
        "zone": zone,
        "status": status,
        "rollover": rollover,
        "next_step": dnssec_service.rollover_next_step(rollover) if rollover else None,
        "form": ui_forms.DnssecEnableForm(),
        "can_manage": has_level(request.user, zone, AccessLevel.MANAGE),
        "backend_error": backend_error,
        "active": "zones",
    })


@login_required
@require_http_methods(["POST"])
def dnssec_enable(request, zone_id: int):
    zone = _zone_for(request.user, zone_id, AccessLevel.MANAGE)
    form = ui_forms.DnssecEnableForm(request.POST)
    if form.is_valid():
        _result, ok = _handle_errors(
            request, dnssec_service.enable_dnssec, request.user, zone,
            algorithm=form.cleaned_data["algorithm"],
            key_style=form.cleaned_data["key_style"],
            nsec3=form.cleaned_data["nsec3"],
            nsec3_iterations=form.cleaned_data.get("nsec3_iterations") or 0,
            nsec3_salt=form.cleaned_data.get("nsec3_salt") or "-",
        )
        if ok:
            messages.success(request, _(
                "The zone is signed. Submit the DS record below to your registrar — "
                "until the parent publishes it, nothing validates yet."
            ))
    else:
        for name, errors in form.errors.items():
            messages.error(request, f"{form[name].label}: {' '.join(errors)}")
    return redirect("ui:dnssec", zone_id=zone.pk)


@login_required
@require_http_methods(["POST"])
def dnssec_disable(request, zone_id: int):
    zone = _zone_for(request.user, zone_id, AccessLevel.MANAGE)
    _result, ok = _handle_errors(request, dnssec_service.disable_dnssec, request.user, zone,
                                 force=request.POST.get("force") == "1")
    if ok:
        messages.success(request, _("DNSSEC disabled."))
    return redirect("ui:dnssec", zone_id=zone.pk)


@login_required
@require_http_methods(["POST"])
def dnssec_key_action(request, zone_id: int, key_id: int):
    zone = _zone_for(request.user, zone_id, AccessLevel.MANAGE)
    action = request.POST.get("action")
    if action == "delete":
        _result, ok = _handle_errors(request, dnssec_service.delete_key, request.user, zone, key_id)
    else:
        state = {"activate": {"active": True}, "take_over": {"active": True, "force": True},
                 "deactivate": {"active": False},
                 "publish": {"published": True}, "withdraw": {"published": False}}.get(action)
        if state is None:
            raise Http404
        _result, ok = _handle_errors(request, dnssec_service.set_key_state, request.user, zone,
                                     key_id, **state)
    if ok:
        messages.success(request, _("Key updated."))
    return redirect("ui:dnssec", zone_id=zone.pk)


@login_required
@require_http_methods(["POST"])
def dnssec_ds_confirm(request, zone_id: int):
    zone = _zone_for(request.user, zone_id, AccessLevel.MANAGE)
    _result, ok = _handle_errors(
        request, dnssec_service.record_ds_confirmation, request.user, zone,
        ds_records=request.POST.getlist("ds"),
        registrar=request.POST.get("registrar", ""),
        notes=request.POST.get("notes", ""),
    )
    if ok:
        messages.success(request, _("Delegation state recorded."))
    return redirect("ui:dnssec", zone_id=zone.pk)


@login_required
@require_http_methods(["POST"])
def dnssec_rollover(request, zone_id: int):
    zone = _zone_for(request.user, zone_id, AccessLevel.MANAGE)
    action = request.POST.get("action", "")

    if action == "start":
        _result, ok = _handle_errors(request, dnssec_service.start_rollover, request.user, zone,
                                     kind=request.POST.get("kind", "ksk"),
                                     algorithm=request.POST.get("algorithm") or None)
        if ok:
            messages.success(request, _("Rollover started — the new key is published."))
        return redirect("ui:dnssec", zone_id=zone.pk)

    rollover = get_object_or_404(KeyRollover, pk=request.POST.get("rollover_id"), zone=zone)
    if action == "cancel":
        _result, ok = _handle_errors(request, dnssec_service.cancel_rollover, request.user,
                                     rollover)
        if ok:
            messages.success(request, _("Rollover cancelled."))
    else:
        _result, ok = _handle_errors(request, dnssec_service.advance_rollover, request.user,
                                     rollover, action,
                                     force=request.POST.get("force") == "1")
        if ok:
            messages.success(request, _("Step completed."))
    return redirect("ui:dnssec", zone_id=zone.pk)


# ─────────────────────────────────────────────────────────────────────────────
# Import
# ─────────────────────────────────────────────────────────────────────────────

@login_required
@require_http_methods(["GET", "POST"])
def zone_import(request):
    """Take one zone file, or an archive full of them.

    Which of the two it is comes from the upload itself rather than a choice
    the operator has to make: a tarball is recognised as a tarball whatever it
    is called, and a single file goes down the single-zone path.
    """
    form = ui_forms.ImportForm(request.POST or None, request.FILES or None)
    if request.method == "POST" and form.is_valid():
        upload = form.cleaned_data.get("file")
        replace = form.cleaned_data["replace_existing"]

        if upload:
            data = upload.read()
            if archive.is_archive(upload.name, data):
                batch, ok = _handle_errors(
                    request, importer.stage_bulk_import, request.user,
                    filename=upload.name, data=data, replace_existing=replace,
                )
                if ok:
                    return redirect("ui:import_batch", batch_id=batch.pk)
                return render(request, "ui/import.html", {"form": form, "active": "zones"})
            content = data.decode("utf-8", "replace")
        else:
            content = form.cleaned_data["content"]

        zone_name = form.cleaned_data.get("zone") or archive.guess_zone_name(
            getattr(upload, "name", ""), content
        )
        if not zone_name:
            messages.error(request, _(
                "Could not tell which zone this file is for — enter the zone name."
            ))
            return render(request, "ui/import.html", {"form": form, "active": "zones"})

        record, ok = _handle_errors(
            request, importer.stage_import, request.user,
            zone_name=zone_name, content=content,
            filename=getattr(upload, "name", ""),
            replace_existing=replace,
        )
        if ok:
            return redirect("ui:import_review", import_id=record.pk)

    return render(request, "ui/import.html", {"form": form, "active": "zones"})


def _batch_for(user, batch_id: int) -> ZoneImportBatch:
    batch = get_object_or_404(ZoneImportBatch, pk=batch_id)
    if batch.created_by_id != user.pk and not user.is_dns_admin:
        raise Http404
    return batch


@login_required
def import_batch(request, batch_id: int):
    """Review everything an archive contained before any of it is written."""
    batch = _batch_for(request.user, batch_id)

    imports = list(batch.imports.order_by("zone_name"))
    return render(request, "ui/import_batch.html", {
        "batch": batch,
        "imports": imports,
        "progress": batch.progress(),
        "running": batch.state == ZoneImportBatch.State.APPLYING and not batch.is_stalled,
        "totals": {
            "zones": len(imports),
            "create": sum(1 for i in imports if i.create_zone),
            "failed": sum(1 for i in imports if i.state == ZoneImport.State.FAILED),
            "records": sum(len(i.parsed_rrsets or []) for i in imports),
        },
        "active": "zones",
    })


@transaction.atomic
def _store_selection(batch: ZoneImportBatch, selected: list[str]) -> None:
    """Keep the ticks of the page, unless the batch has been started since.

    What is being applied is what was confirmed; an old tab must not change it.
    """
    states = (ZoneImportBatch.State.PARSED, ZoneImportBatch.State.PARTIAL)
    if not ZoneImportBatch.objects.select_for_update().filter(pk=batch.pk,
                                                              state__in=states).exists():
        return
    wanted = {int(pk) for pk in selected if pk.isdigit()}
    offered = batch.imports.filter(state=ZoneImport.State.PARSED)
    offered.filter(pk__in=wanted).update(selected=True)
    offered.exclude(pk__in=wanted).update(selected=False)


@login_required
@require_http_methods(["POST"])
def import_batch_select(request, batch_id: int):
    """Include or exclude single zones from a batch before applying it."""
    batch = _batch_for(request.user, batch_id)
    _store_selection(batch, request.POST.getlist("selected"))
    messages.success(request, _("Selection saved."))
    return redirect("ui:import_batch", batch_id=batch.pk)


@login_required
@require_http_methods(["POST"])
def import_batch_apply(request, batch_id: int):
    batch = _batch_for(request.user, batch_id)
    # The ticks on the page are what the operator confirms, whether or not they
    # pressed "Save selection" first.
    _store_selection(batch, request.POST.getlist("selected"))
    _batch, ok = _handle_errors(request, importer.start_bulk_import, request.user, batch)
    if ok:
        messages.info(request, _("The import is running in the background."))
    return redirect("ui:import_batch", batch_id=batch_id)


@login_required
def import_review(request, import_id: int):
    record = get_object_or_404(ZoneImport, pk=import_id)
    if record.created_by_id != request.user.pk and not request.user.is_dns_admin:
        raise Http404
    return render(request, "ui/import_review.html", {"record": record, "active": "zones"})


@login_required
@require_http_methods(["POST"])
def import_apply(request, import_id: int):
    record = get_object_or_404(ZoneImport, pk=import_id)
    if record.created_by_id != request.user.pk and not request.user.is_dns_admin:
        raise Http404
    record, ok = _handle_errors(request, importer.apply_import, request.user, record)
    if ok and record.state == ZoneImport.State.QUEUED:
        messages.info(request, _("The zone requires approval — the import is waiting for a "
                                 "second person to approve it."))
        return redirect("ui:approvals")
    if ok:
        messages.success(request, _("Import applied."))
        zone = Zone.objects.filter(name=record.zone_name).first()
        if zone:
            return redirect("ui:zone_detail", zone_id=zone.pk)
    return redirect("ui:import_review", import_id=import_id)


# ─────────────────────────────────────────────────────────────────────────────
# Approvals and audit
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def approvals(request):
    state = request.GET.get("state", ChangeRequest.State.PENDING)
    reviewable = _reviewable_zones(request.user)
    queryset = ChangeRequest.objects.filter(
        Q(zone__in=reviewable) | Q(requested_by=request.user)
    ).select_related("zone", "requested_by", "reviewed_by").distinct()
    if state:
        queryset = queryset.filter(state=state)

    paginator = Paginator(queryset.order_by("-requested_at"), 50)
    return render(request, "ui/approvals.html", {
        "page": paginator.get_page(request.GET.get("page")),
        "state": state,
        "states": ChangeRequest.State.choices,
        "active": "approvals",
    })


def _change_for(user, request_id: int) -> ChangeRequest:
    """A change request of a zone ``user`` may see; any other does not exist for them."""
    return get_object_or_404(ChangeRequest.objects.select_related("zone")
                             .filter(zone__in=visible_zones(user)), pk=request_id)


def _change_error(user, change: ChangeRequest) -> str:
    """Why a change was refused or failed, as far as ``user`` may read it."""
    if not change.error or user.is_dns_admin:
        return change.error
    # Requests of earlier versions hold what the client of the PowerDNS API
    # said, internal addresses included. Newer ones never start like that.
    if change.error.startswith("PowerDNS "):
        return _("DNS administrators can see the reason.")
    return change.error


@login_required
def approval_detail(request, request_id: int):
    change = _change_for(request.user, request_id)
    return render(request, "ui/approval_detail.html", {
        "change": change,
        "error": _change_error(request.user, change),
        "can_approve": (has_level(request.user, change.zone, AccessLevel.APPROVE)
                        and change.requested_by_id != request.user.pk),
        "is_requester": change.requested_by_id == request.user.pk,
        "active": "approvals",
    })


@login_required
@require_http_methods(["POST"])
def approval_decide(request, request_id: int):
    change = _change_for(request.user, request_id)
    action = request.POST.get("action")
    comment = request.POST.get("comment", "")

    if action == "approve":
        _result, ok = _handle_errors(request, record_service.approve_change, request.user,
                                     change, comment)
        if ok:
            messages.success(request, _("Approved and applied."))
    elif action == "reject":
        _result, ok = _handle_errors(request, record_service.reject_change, request.user,
                                     change, comment)
        if ok:
            messages.success(request, _("Rejected."))
    elif action == "withdraw":
        _result, ok = _handle_errors(request, record_service.withdraw_change, request.user, change)
        if ok:
            messages.success(request, _("Withdrawn."))
    return redirect("ui:approval_detail", request_id=change.pk)


@login_required
def audit(request):
    entries = AuditEntry.objects.select_related("actor")
    if not request.user.is_dns_admin:
        # Non-administrators see the zones they hold access to, and their own
        # actions — not the whole installation's history.
        names = list(visible_zones(request.user).values_list("name", flat=True))
        entries = entries.filter(Q(zone__in=names) | Q(actor=request.user))

    zone_filter = request.GET.get("zone", "").strip()
    if zone_filter:
        entries = entries.filter(zone__icontains=zone_filter)
    action = request.GET.get("action", "").strip()
    if action:
        entries = entries.filter(action=action)

    paginator = Paginator(entries.order_by("-at"), 100)
    return render(request, "ui/audit.html", {
        "page": paginator.get_page(request.GET.get("page")),
        "zone_filter": zone_filter,
        "action": action,
        "actions": AuditEntry.Action.choices,
        "active": "audit",
    })


# ─────────────────────────────────────────────────────────────────────────────
# Profile and administration
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def profile(request):
    return render(request, "ui/profile.html", {
        "zones": visible_zones(request.user).order_by("name")[:100],
        "groups": request.user.dns_groups.all(),
        "tokens": request.user.api_tokens.filter(revoked_at__isnull=True),
    })


@login_required
@admin_required
def admin_home(request):
    return render(request, "ui/admin/home.html", {
        "user_count": User.objects.count(),
        "group_count": Group.objects.count(),
        "zone_count": Zone.objects.count(),
        "pending_count": ChangeRequest.objects.filter(state=ChangeRequest.State.PENDING).count(),
        "active": "admin",
    })


@login_required
@admin_required
def user_list(request):
    users = User.objects.annotate(group_count=Count("group_memberships")).order_by("username")
    return render(request, "ui/admin/user_list.html", {"users": users, "active": "admin"})


def _audit_fields(form, *, saved: bool = False) -> dict:
    """The model fields a form edits, as stored before or as submitted."""
    source = form.initial if saved else form.cleaned_data
    return {name: source.get(name) for name in form._meta.fields}


@login_required
@admin_required
@require_http_methods(["GET", "POST"])
def user_edit(request, user_id: int | None = None):
    instance = get_object_or_404(User, pk=user_id) if user_id else None
    form = UserForm(request.POST or None, instance=instance)
    before = _audit_fields(form, saved=True) if instance else None
    if request.method == "POST" and form.is_valid():
        with transaction.atomic():
            user = form.save()
            after = _audit_fields(form)
            if form.cleaned_data.get("password1"):
                after["password"] = "changed"
            audit_log.record("update" if instance else "create", "user",
                             summary=_("User %(name)s saved") % {"name": user},
                             object_id=user.pk, before=before, after=after)
        messages.success(request, _("User %(name)s saved.") % {"name": user})
        return redirect("ui:user_list")
    return render(request, "ui/admin/user_form.html", {
        "form": form, "instance": instance, "active": "admin",
        "memberships": instance.group_memberships.select_related("group") if instance else [],
        "all_groups": Group.objects.order_by("name"),
    })


@login_required
@admin_required
@require_http_methods(["POST"])
def user_membership(request, user_id: int):
    user = get_object_or_404(User, pk=user_id)
    require_may_manage(request.user, user)
    group = get_object_or_404(Group, pk=request.POST.get("group_id"))
    names = {"name": user, "group": group.name}
    with transaction.atomic():
        if request.POST.get("action") == "remove":
            changed, _per_model = GroupMembership.objects.filter(user=user, group=group).delete()
            action, summary = "delete", _("%(name)s removed from group %(group)s") % names
        else:
            _membership, changed = GroupMembership.objects.get_or_create(user=user, group=group)
            action, summary = "create", _("%(name)s added to group %(group)s") % names
        if changed:
            audit_log.record(action, "group_membership", summary=summary, object_id=user.pk)
    return redirect("ui:user_edit", user_id=user.pk)


@login_required
@admin_required
def group_list(request):
    groups = Group.objects.annotate(member_count=Count("memberships")).order_by("name")
    return render(request, "ui/admin/group_list.html", {"groups": groups, "active": "admin"})


@login_required
@admin_required
@require_http_methods(["GET", "POST"])
def group_edit(request, group_id: int | None = None):
    instance = get_object_or_404(Group, pk=group_id) if group_id else None
    form = GroupForm(request.POST or None, instance=instance)
    before = _audit_fields(form, saved=True) if instance else None
    if request.method == "POST" and form.is_valid():
        with transaction.atomic():
            group = form.save()
            audit_log.record("update" if instance else "create", "group",
                             summary=_("Group %(name)s saved") % {"name": group},
                             object_id=group.pk, before=before, after=_audit_fields(form))
        messages.success(request, _("Group %(name)s saved.") % {"name": group})
        return redirect("ui:group_list")
    return render(request, "ui/admin/group_form.html", {
        "form": form, "instance": instance, "active": "admin",
        "members": instance.memberships.select_related("user") if instance else [],
        "assignments": instance.zone_assignments.select_related("zone") if instance else [],
    })


@login_required
@admin_required
@require_http_methods(["GET", "POST"])
def branding_edit(request, branding_id: int | None = None):
    """The whitelabel editor: colours, type and logos, applied without a redeploy."""
    instance = (get_object_or_404(Branding, pk=branding_id) if branding_id
                else Branding.objects.filter(is_active=True).first())
    form = ui_forms.BrandingForm(request.POST or None, request.FILES or None, instance=instance)

    if request.method == "POST" and form.is_valid():
        theme = form.save(commit=False)
        theme.is_active = True
        theme.save()
        audit_log.record("update", "branding", object_id=theme.pk,
                         summary=_("Theme %(name)s saved") % {"name": theme.name},
                         after={"changed": form.changed_data})
        messages.success(request, _("Appearance saved."))
        return redirect("ui:branding")

    return render(request, "ui/admin/branding.html", {
        "form": form,
        "themes": Branding.objects.order_by("name"),
        "instance": instance,
        "active": "admin",
    })


@login_required
@admin_required
@require_http_methods(["POST"])
def branding_activate(request, branding_id: int):
    theme = get_object_or_404(Branding, pk=branding_id)
    theme.is_active = True
    theme.save()
    audit_log.record("update", "branding", object_id=theme.pk,
                     summary=_("Theme %(name)s activated") % {"name": theme.name})
    messages.success(request, _("Theme %(name)s activated.") % {"name": theme.name})
    return redirect("ui:branding")


@login_required
@admin_required
def ipam_status(request):
    """What the IPAM synchronisation has been doing, and where it disagrees."""
    from apps.ipam.models import AddressSync
    from apps.ipam.service import enabled as ipam_enabled

    conflicts = AddressSync.objects.filter(conflict=True).order_by("-last_synced_at")[:200]
    return render(request, "ui/admin/ipam.html", {
        "enabled": ipam_enabled(),
        "conflicts": conflicts,
        "pending": AddressSync.objects.filter(
            Q(push_pending=True) | Q(pull_pending=True)
            | Q(change_request__state=ChangeRequest.State.PENDING))[:200],
        "recent": AddressSync.objects.order_by("-last_synced_at")[:100],
        "active": "admin",
    })


# ─────────────────────────────────────────────────────────────────────────────
# Nameserver sets
# ─────────────────────────────────────────────────────────────────────────────

@login_required
@admin_required
@require_http_methods(["POST"])
def ipam_conflict_seen(request, pk: int):
    from apps.ipam.models import AddressSync
    from apps.ipam.service import acknowledge_conflict

    acknowledge_conflict(get_object_or_404(AddressSync, pk=pk))
    return redirect("ui:ipam_status")


def _rollout_running(nameserver_set: NameserverSet) -> bool:
    """Is a worker still on it? One that was killed leaves "running" behind."""
    rollout = nameserver_set.rollout or {}
    active_at = parse_datetime(rollout.get("active_at") or "")
    return (rollout.get("state") == "running" and active_at is not None
            and active_at > timezone.now() - work_lease())


@login_required
@admin_required
def nameserver_set_list(request):
    sets = list(NameserverSet.objects.annotate(zone_total=Count("zones")).order_by("name"))
    for nameserver_set in sets:
        nameserver_set.rollout_running = _rollout_running(nameserver_set)
    return render(request, "ui/admin/nameserver_sets.html", {
        "sets": sets,
        "running": any(s.rollout_running for s in sets),
        "has_default": any(s.is_default for s in sets),
        "unassigned": Zone.objects.filter(nameserver_set__isnull=True).count(),
        "active": "admin",
    })


def _save_set_with_servers(user, form, formset) -> tuple[NameserverSet, list[str]]:
    """Save a set together with its servers, or neither.

    The set is only complete once its servers exist, so "has at least one
    nameserver" can be checked only after the formset is written. A refusal
    then has to take back the deleted servers and their stored API keys.

    Returns the set, and what is left to do by hand on servers that went.
    """
    before = zone_services.stored_servers(form.instance)
    with zone_services.changing_servers() as carried:
        saved = zone_services.save_nameserver_set(user, form.save(commit=False))
        formset.instance = saved
        after = [f.instance for f in formset.forms
                 if f not in formset.deleted_forms and (f.instance.pk or f.has_changed())]
        left = zone_services.release_servers(
            user, saved, before, after, carried=carried,
            delete_zones=form.cleaned_data["delete_placed_zones"])
        formset.save()
        return zone_services.save_nameserver_set(user, saved), left


def _apply_set(request, nameserver_set: NameserverSet, *,
               update_ns_records: bool = False) -> None:
    rollout, ok = _handle_errors(
        request, zone_services.start_set_rollout, request.user, nameserver_set,
        update_ns_records=update_ns_records,
    )
    if ok:
        messages.info(request, _(
            "The set is being applied to %(count)d zone(s) in the background. "
            "The list below shows how far it is."
        ) % {"count": rollout["total"]})


@login_required
@admin_required
@require_http_methods(["GET", "POST"])
def nameserver_set_edit(request, set_id: int | None = None):
    instance = get_object_or_404(NameserverSet, pk=set_id) if set_id else None
    form = ui_forms.NameserverSetForm(request.POST or None, instance=instance)
    formset = ui_forms.NameserverFormSet(request.POST or None, instance=instance)

    if request.method == "POST" and form.is_valid() and formset.is_valid():
        result, ok = _handle_errors(request, _save_set_with_servers, request.user, form, formset)
        if ok:
            saved, left = result
            messages.success(request, _("Nameserver set saved."))
            for note in left:
                messages.warning(request, note)
            if form.cleaned_data["apply_to_zones"]:
                _apply_set(request, saved)
            return redirect("ui:nameserver_sets")

    return render(request, "ui/admin/nameserver_set_form.html", {
        "form": form,
        "formset": formset,
        "instance": instance,
        "zones": instance.zones.order_by("name")[:100] if instance else [],
        "provisioning_api": Nameserver.Provisioning.API,
        "active": "admin",
    })


@login_required
@admin_required
@require_http_methods(["POST"])
def nameserver_test_api(request, nameserver_id: int):
    """Check a secondary's API before a zone depends on it."""
    from apps.zones import slaves

    nameserver = get_object_or_404(Nameserver, pk=nameserver_id)
    info, ok = _handle_errors(request, slaves.test_api, nameserver)
    if ok:
        messages.success(request, _("%(host)s answered: PowerDNS %(version)s.")
                         % {"host": nameserver, "version": info["version"]})
    return redirect("ui:nameserver_set_edit", set_id=nameserver.nameserver_set_id)


@login_required
@require_http_methods(["GET", "POST"])
def zone_secondaries(request, zone_id: int):
    """What each secondary of this zone is doing."""
    from apps.zones import slaves

    zone = _zone_for(request.user, zone_id)
    if request.method == "POST" and has_level(request.user, zone, AccessLevel.MANAGE):
        action = request.POST.get("action")
        if action == "check":
            _result, ok = _handle_errors(request, slaves.check_zone, zone)
            if ok:
                messages.success(request, _("Secondaries queried."))
        elif action == "provision":
            _result, ok = _handle_errors(request, slaves.provision_zone, zone,
                                         actor=request.user)
            if ok:
                messages.success(request, _("Secondaries prepared."))
        return redirect("ui:zone_secondaries", zone_id=zone.pk)

    states = list(zone.slave_states.select_related("nameserver"))
    # What the secondaries were compared with: PowerDNS may serve a newer
    # serial than the stored one the mirror knows.
    served = max((s.primary_serial for s in states if s.primary_serial), default=0)
    return render(request, "ui/zone_secondaries.html", {
        "zone": zone,
        "serial": max(served, zone.serial),
        "states": states,
        "can_manage": has_level(request.user, zone, AccessLevel.MANAGE),
        "active": "zones",
    })


@login_required
@admin_required
@require_http_methods(["POST"])
def nameserver_set_apply(request, set_id: int):
    nameserver_set = get_object_or_404(NameserverSet, pk=set_id)
    _apply_set(request, nameserver_set,
               update_ns_records=request.POST.get("update_ns_records") == "1")
    return redirect("ui:nameserver_sets")


@login_required
@admin_required
@require_http_methods(["POST"])
def nameserver_set_delete(request, set_id: int):
    nameserver_set = get_object_or_404(NameserverSet, pk=set_id)
    left, ok = _handle_errors(request, zone_services.delete_nameserver_set,
                              request.user, nameserver_set)
    if ok:
        messages.success(request, _("Nameserver set deleted."))
        for note in left:
            messages.warning(request, note)
    return redirect("ui:nameserver_sets")


# ─────────────────────────────────────────────────────────────────────────────
# Split horizon
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def split_horizon_list(request, zone_id: int):
    """Names in this zone that answer differently per client network."""
    from apps.records import split_horizon

    zone = _zone_for(request.user, zone_id)
    try:
        records = schedule_service.annotate(zone, split_horizon.list_split_records(zone))
        backend_error = ""
    except DnsManagerError as exc:
        records, backend_error = [], _error_text(request, exc)

    return render(request, "ui/split_horizon.html", {
        "zone": zone,
        "records": records,
        "can_edit": can_edit_record_type(request.user, zone, "LUA"),
        "lua_enabled_on_zone": zone.lua_records_enabled,
        "lua_enabled_on_server": split_horizon.server_supports_lua(),
        "backend_error": backend_error,
        "active": "zones",
    })


@login_required
@require_http_methods(["GET", "POST"])
def split_horizon_edit(request, zone_id: int, name: str | None = None, query_type: str = ""):
    from apps.records import split_horizon

    zone = _zone_for(request.user, zone_id, AccessLevel.EDIT)
    if not can_edit_record_type(request.user, zone, "LUA"):
        messages.error(request, _(
            "Split answers are built on LUA records, which run inside the nameserver. "
            "A DNS administrator has to allow them for this zone first."
        ))
        return redirect("ui:split_horizon", zone_id=zone.pk)

    existing = split_horizon.get_split_record(zone, name, query_type) if name else None
    if name and existing is None:
        raise Http404
    if existing and not existing["parsed"]:
        messages.warning(request, _(
            "This LUA record was not written here, so it is shown as it is rather than "
            "rewritten into rules."
        ))
        return redirect("ui:split_horizon", zone_id=zone.pk)

    if request.method == "POST":
        form = ui_forms.SplitRecordForm(request.POST)
        formset = ui_forms.SplitRuleFormSet(request.POST)
        if form.is_valid() and formset.is_valid():
            rules = [
                split_horizon.Rule(rule.cleaned_data["networks"],
                                   rule.cleaned_data["answers"])
                for rule in formset
                if rule.is_filled
            ]
            rules.append(split_horizon.Rule(list(split_horizon.DEFAULT_NETWORKS),
                                            form.cleaned_data["default_answers"]))

            result, ok = _handle_errors(
                request, split_horizon.save, request.user, zone,
                name=form.cleaned_data["name"],
                query_type=form.cleaned_data["query_type"],
                rules=rules,
                # For a new record the form cannot know the TTL of the name's other
                # answers. Left as it was, its default is no wish to change that.
                ttl=(form.cleaned_data["ttl"] if existing or "ttl" in form.changed_data
                     else None),
                # The page does not show the comment, so an empty one keeps it.
                comment=form.cleaned_data["comment"] or None,
                replaces=existing["name"] if existing else None,
                replaces_type=existing["query_type"] if existing else "",
                window=form.window(),
            )
            if ok:
                if result.get("scheduled"):
                    _flash_result(request, result)
                elif result.get("applied", True):
                    messages.success(request, _("Split answers saved."))
                else:
                    messages.info(request, _("Submitted for approval."))
                return redirect("ui:split_horizon", zone_id=zone.pk)
    else:
        initial, rule_initial = {}, []
        if existing:
            initial = {
                "name": existing["short_name"] if existing["short_name"] != "@" else "",
                "query_type": existing["query_type"],
                "ttl": existing["ttl"],
                "default_answers": "\n".join(
                    existing["rules"][-1].answers if existing["rules"] else []
                ),
            }
            rule_initial = [
                {"networks": "\n".join(rule.networks), "answers": "\n".join(rule.answers)}
                for rule in existing["rules"][:-1]
            ]
        form = ui_forms.SplitRecordForm(initial=initial)
        if existing:
            form.show_served_ttl(existing["ttl_served"])
        formset = ui_forms.SplitRuleFormSet(initial=rule_initial)

    return render(request, "ui/split_horizon_form.html", {
        "zone": zone,
        "form": form,
        "formset": formset,
        "existing": existing,
        "active": "zones",
    })


@login_required
@require_http_methods(["POST"])
def split_horizon_delete(request, zone_id: int, name: str, query_type: str):
    from apps.records import split_horizon

    zone = _zone_for(request.user, zone_id, AccessLevel.EDIT)
    result, ok = _handle_errors(request, split_horizon.delete, request.user, zone, name,
                                query_type)
    if ok:
        if result.get("applied", True):
            messages.success(request, _("Split answers removed."))
        else:
            messages.info(request, _("Submitted for approval."))
    return redirect("ui:split_horizon", zone_id=zone.pk)


def health(request):
    """Unauthenticated liveness probe for the deployment automation."""
    return JsonResponse({"status": "ok"})
