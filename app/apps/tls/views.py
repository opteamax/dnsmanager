"""Certificate management pages.

Everything an administrator needs to get TLS working, in one place: the CA
account, the certificate list with what is expiring, and the three ways to
obtain one.
"""

from __future__ import annotations

import logging

from django.contrib import messages
from django.contrib.auth.decorators import login_required, user_passes_test
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.translation import gettext as _
from django.views.decorators.http import require_http_methods

from apps.core.exceptions import DnsManagerError
from apps.tls import acme_sh, service, storage
from apps.tls.forms import AcmeAccountForm, CertificateForm, CsrForm, UploadForm
from apps.tls.models import AcmeAccount, Certificate

logger = logging.getLogger(__name__)

admin_required = user_passes_test(lambda u: u.is_authenticated and u.is_dns_admin)


def _run(request, func, *args, **kwargs):
    try:
        return func(*args, **kwargs), True
    except DnsManagerError as exc:
        messages.error(request, str(exc))
        return None, False
    except Exception as exc:
        logger.exception("certificate operation failed")
        messages.error(request, str(exc))
        return None, False


@login_required
@admin_required
def certificate_list(request):
    service.refresh_all_states()
    certificates = Certificate.objects.all().prefetch_related("events")
    return render(request, "tls/list.html", {
        "certificates": certificates,
        "accounts": AcmeAccount.objects.all(),
        "acme_sh_available": acme_sh.available(),
        "tls_root": storage.tls_root(),
        "attention": [c for c in certificates
                      if c.state in (Certificate.State.EXPIRING, Certificate.State.EXPIRED,
                                     Certificate.State.FAILED)],
        "active": "admin",
    })


@login_required
@admin_required
@require_http_methods(["GET", "POST"])
def account_edit(request, account_id: int | None = None):
    instance = get_object_or_404(AcmeAccount, pk=account_id) if account_id else None
    form = AcmeAccountForm(request.POST or None, instance=instance)

    if request.method == "POST" and form.is_valid():
        account = form.save(commit=False)
        account, ok = _run(request, service.save_account, request.user, account,
                           hmac=form.cleaned_data.get("eab_hmac"))
        if ok:
            if not account.is_registered:
                _account, registered = _run(request, service.register_account,
                                            request.user, account)
                if registered:
                    messages.success(request, _("Registered with the certificate authority."))
            else:
                messages.success(request, _("Account saved."))
            return redirect("tls:list")

    return render(request, "tls/account_form.html", {
        "form": form, "instance": instance, "active": "admin",
    })


@login_required
@admin_required
@require_http_methods(["POST"])
def account_register(request, account_id: int):
    account = get_object_or_404(AcmeAccount, pk=account_id)
    _result, ok = _run(request, service.register_account, request.user, account)
    if ok:
        messages.success(request, _("Registered with %(ca)s.") % {"ca": account.ca_label})
    return redirect("tls:list")


@login_required
@admin_required
@require_http_methods(["GET", "POST"])
def certificate_create(request):
    form = CertificateForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        certificate = form.save(commit=False)
        created, ok = _run(
            request, service.create_certificate, request.user,
            name=certificate.name,
            primary_domain=certificate.primary_domain,
            additional_domains=certificate.additional_domains,
            mode=certificate.mode,
            key_type=certificate.key_type,
            acme_account=certificate.acme_account,
            challenge=certificate.challenge,
            acme_sh_ca=certificate.acme_sh_ca,
            acme_sh_email=certificate.acme_sh_email,
            acme_sh_dns_plugin=certificate.acme_sh_dns_plugin,
            acme_sh_env_encrypted=certificate.acme_sh_env_encrypted,
            acme_sh_env_keys=certificate.acme_sh_env_keys,
            auto_renew=certificate.auto_renew,
            renew_before_days=certificate.renew_before_days,
            is_default=certificate.is_default,
        )
        if ok:
            messages.success(request, _("Certificate created. Request it when you are ready."))
            return redirect("tls:detail", certificate_id=created.pk)

    return render(request, "tls/certificate_form.html", {
        "form": form,
        "acme_sh_available": acme_sh.available(),
        "has_account": AcmeAccount.objects.exists(),
        "active": "admin",
    })


@login_required
@admin_required
@require_http_methods(["GET", "POST"])
def certificate_edit(request, certificate_id: int):
    certificate = get_object_or_404(Certificate, pk=certificate_id)
    form = CertificateForm(request.POST or None, instance=certificate)
    if request.method == "POST" and form.is_valid():
        _result, ok = _run(request, service.update_certificate, request.user,
                           form.save(commit=False))
        if ok:
            messages.success(request, _("Certificate settings saved."))
            return redirect("tls:detail", certificate_id=certificate.pk)
    return render(request, "tls/certificate_form.html", {
        "form": form, "certificate": certificate,
        "acme_sh_available": acme_sh.available(),
        "has_account": AcmeAccount.objects.exists(),
        "active": "admin",
    })


@login_required
@admin_required
def certificate_detail(request, certificate_id: int):
    certificate = get_object_or_404(Certificate, pk=certificate_id)
    certificate.refresh_state()
    return render(request, "tls/detail.html", {
        "certificate": certificate,
        "events": certificate.events.all()[:50],
        "csr_form": CsrForm(),
        "upload_form": UploadForm(),
        "has_csr": certificate.csr_path.exists(),
        "has_pending_key": certificate.pending_key_path.exists(),
        "active": "admin",
    })


@login_required
@admin_required
@require_http_methods(["POST"])
def certificate_issue(request, certificate_id: int):
    certificate = get_object_or_404(Certificate, pk=certificate_id)
    _result, ok = _run(request, service.request_issue, request.user, certificate,
                       force=request.POST.get("force") == "1")
    if ok:
        messages.success(request, _(
            "Request started. The state and the history below show how it went."
        ))
    return redirect("tls:detail", certificate_id=certificate_id)


@login_required
@admin_required
@require_http_methods(["POST"])
def certificate_csr(request, certificate_id: int):
    certificate = get_object_or_404(Certificate, pk=certificate_id)
    form = CsrForm(request.POST)
    if not form.is_valid():
        messages.error(request, _("Check the subject fields."))
        return redirect("tls:detail", certificate_id=certificate_id)

    _csr, ok = _run(request, service.generate_csr, request.user, certificate,
                    **form.cleaned_data)
    if ok:
        messages.success(request, _(
            "Key and CSR created. Download the CSR, have it signed, and upload the "
            "certificate here — the key never leaves this server."
        ))
    return redirect("tls:detail", certificate_id=certificate_id)


@login_required
@admin_required
def certificate_download_csr(request, certificate_id: int):
    certificate = get_object_or_404(Certificate, pk=certificate_id)
    if not certificate.csr_path.exists():
        messages.error(request, _("There is no CSR for this certificate yet."))
        return redirect("tls:detail", certificate_id=certificate_id)

    response = HttpResponse(certificate.csr_path.read_bytes(),
                            content_type="application/pkcs10")
    response["Content-Disposition"] = f'attachment; filename="{certificate.name}.csr"'
    return response


@login_required
@admin_required
def certificate_download(request, certificate_id: int):
    """Download the certificate chain. The private key is never served."""
    certificate = get_object_or_404(Certificate, pk=certificate_id)
    if not certificate.has_certificate:
        messages.error(request, _("This certificate has not been issued yet."))
        return redirect("tls:detail", certificate_id=certificate_id)

    response = HttpResponse(certificate.certificate_path.read_bytes(),
                            content_type="application/x-pem-file")
    response["Content-Disposition"] = f'attachment; filename="{certificate.name}-fullchain.pem"'
    return response


@login_required
@admin_required
@require_http_methods(["POST"])
def certificate_upload(request, certificate_id: int):
    certificate = get_object_or_404(Certificate, pk=certificate_id)
    form = UploadForm(request.POST, request.FILES)
    if not form.is_valid():
        for error in form.non_field_errors():
            messages.error(request, error)
        return redirect("tls:detail", certificate_id=certificate_id)

    _result, ok = _run(request, service.upload_certificate, request.user, certificate,
                       certificate_pem=form.cleaned_data["certificate"],
                       key_pem=form.cleaned_data["key"] or None)
    if ok:
        messages.success(request, _(
            "Certificate installed, valid until %(date)s."
        ) % {"date": certificate.not_after.strftime("%Y-%m-%d")})
    return redirect("tls:detail", certificate_id=certificate_id)


@login_required
@admin_required
@require_http_methods(["POST"])
def certificate_set_default(request, certificate_id: int):
    certificate = get_object_or_404(Certificate, pk=certificate_id)
    _result, ok = _run(request, service.set_default, request.user, certificate)
    if ok:
        messages.success(request, _("This certificate now serves the web interface."))
    return redirect("tls:detail", certificate_id=certificate_id)


@login_required
@admin_required
@require_http_methods(["POST"])
def certificate_delete(request, certificate_id: int):
    certificate = get_object_or_404(Certificate, pk=certificate_id)
    _result, ok = _run(request, service.delete_certificate, request.user, certificate)
    if ok:
        messages.success(request, _("Certificate and its key removed."))
        return redirect("tls:list")
    return redirect("tls:detail", certificate_id=certificate_id)


@login_required
@admin_required
@require_http_methods(["POST"])
def redeploy(request):
    """Rewrite the web server configuration from what is on disk."""
    count, ok = _run(request, service.deploy)
    if ok:
        messages.success(request, _(
            "%(count)d server block(s) written and nginx asked to reload."
        ) % {"count": count})
    return redirect("tls:list")
