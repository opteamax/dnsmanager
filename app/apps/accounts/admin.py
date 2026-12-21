from django.contrib import admin
from django.contrib.auth.admin import UserAdmin as DjangoUserAdmin

from apps.accounts.models import ApiToken, Group, GroupMembership, User
from apps.core.admin import AuditedAdmin


@admin.register(User)
class UserAdmin(AuditedAdmin, DjangoUserAdmin):
    list_display = ("username", "display_name", "email", "auth_provider", "is_dns_admin",
                    "is_active", "last_login")
    list_filter = ("auth_provider", "is_dns_admin", "is_active", "is_staff")
    search_fields = ("username", "display_name", "email", "external_id")
    fieldsets = (*DjangoUserAdmin.fieldsets,
        ("dnsmanager", {"fields": ("display_name", "auth_provider", "external_id",
                                   "is_dns_admin", "language", "totp_confirmed_at",
                                   "access_suspended_at", "last_login_ip")}),
    )
    readonly_fields = ("totp_confirmed_at", "access_suspended_at", "last_login_ip")


class GroupMembershipInline(admin.TabularInline):
    model = GroupMembership
    extra = 0
    autocomplete_fields = ("user",)


@admin.register(Group)
class GroupAdmin(AuditedAdmin):
    list_display = ("name", "source", "external_id", "created_at")
    search_fields = ("name", "description", "external_id")
    inlines = [GroupMembershipInline]


@admin.register(ApiToken)
class ApiTokenAdmin(AuditedAdmin):
    audit_type = "api_token"
    list_display = ("name", "user", "prefix", "read_only", "created_at", "last_used_at",
                    "revoked_at")
    list_filter = ("read_only",)
    search_fields = ("name", "user__username", "prefix")
    # Handed to somebody else, a token would act as that person.
    readonly_fields = ("user", "prefix", "token_hash", "last_used_at")

    # A token is shown once, when its owner creates it. One made here would
    # have no value anybody knows.
    def has_add_permission(self, request):
        return False
