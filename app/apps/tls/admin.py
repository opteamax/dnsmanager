from django.contrib import admin

from apps.tls import service
from apps.tls.models import AcmeAccount, Certificate, CertificateEvent


@admin.register(AcmeAccount)
class AcmeAccountAdmin(admin.ModelAdmin):
    list_display = ("name", "ca_label", "email", "is_registered", "is_default")
    search_fields = ("name", "email", "directory_url")
    readonly_fields = ("account_uri", "registered_at", "eab_hmac_encrypted")


class CertificateEventInline(admin.TabularInline):
    model = CertificateEvent
    extra = 0
    readonly_fields = ("at", "kind", "message", "detail", "actor")
    can_delete = False


@admin.register(Certificate)
class CertificateAdmin(admin.ModelAdmin):
    list_display = ("name", "primary_domain", "mode", "state", "not_after",
                    "auto_renew", "is_default")
    list_filter = ("mode", "state", "auto_renew", "is_default")
    search_fields = ("name", "primary_domain")
    readonly_fields = ("state", "serial", "fingerprint_sha256", "issuer", "not_before", "not_after",
                       "last_issued_at", "last_attempt_at", "last_error",
                       "acme_sh_env_keys")
    inlines = [CertificateEventInline]

    def get_readonly_fields(self, request, obj=None):
        # The name is the directory the files are in.
        return (*super().get_readonly_fields(request, obj), *(("name",) if obj else ()))

    # The files and the web server follow the rows here as well.
    def save_model(self, request, obj, form, change):
        super().save_model(request, obj, form, change)
        service.deploy()

    def delete_model(self, request, obj):
        service.remove_certificate(obj)

    def delete_queryset(self, request, queryset):
        for certificate in queryset:
            service.remove_certificate(certificate)


@admin.register(CertificateEvent)
class CertificateEventAdmin(admin.ModelAdmin):
    list_display = ("at", "certificate", "kind", "message")
    list_filter = ("kind",)
    search_fields = ("certificate__name", "message", "detail")

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False
