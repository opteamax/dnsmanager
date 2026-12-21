"""Remove the second factor of one local account.

For a lost device, and for a changed SECRET_KEY, which makes the stored
secrets unreadable: nobody with a second factor can sign in then, possibly
including every administrator — so this has to work without the interface.
"""

from django.core.management.base import BaseCommand, CommandError
from django.utils.translation import gettext as _

from apps.accounts.models import User
from apps.core import audit
from apps.core.middleware import acting_as


class Command(BaseCommand):
    help = "Remove the second factor of a local account, so it can enrol a new one."

    def add_arguments(self, parser):
        parser.add_argument("username")

    def handle(self, *args, username, **options):
        user = User.objects.filter(username=username).first()
        if user is None:
            raise CommandError(f"There is no account named {username!r}.")
        if not user.has_totp:
            self.stdout.write(f"{username} has no second factor.")
            return
        user.clear_totp()
        with acting_as(None, source="cli"):
            audit.record("update", "user", summary=_("Second factor reset by an operator"),
                         object_id=user.pk, after={"username": user.username})
        self.stdout.write(self.style.SUCCESS(
            f"Second factor of {username} removed. Until a new one is set up, the password "
            "alone signs this account in."
        ))
