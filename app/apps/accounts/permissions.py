"""Who may administer whom."""

from __future__ import annotations

from django.utils.translation import gettext as _

from apps.core.exceptions import PermissionDenied


def may_manage(actor, user) -> bool:
    """May ``actor`` change the account ``user``?

    A DNS administrator manages accounts, but a superuser can also reach the
    raw data in the Django admin. That right is granted separately, so it must
    not be a password reset away.
    """
    return not user.is_superuser or bool(getattr(actor, "is_superuser", False))


def require_may_manage(actor, user) -> None:
    if not may_manage(actor, user):
        raise PermissionDenied(
            _("This account is a superuser. Only another superuser can change it."))
