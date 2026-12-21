"""Idempotent baseline setup, run on every container start.

Creates what an empty installation needs to be usable — a default theme, the
periodic jobs, and (only when asked, via environment variables) a first
administrator so somebody can sign in at all.
"""

from __future__ import annotations

import json
import os

from django.core.management.base import BaseCommand
from django.db import transaction

IPAM_PULL = "dnsmanager: pull IPAM changes"


def _from_environment(every: tuple[int, str]) -> str:
    """What the description of a job says whose interval we have set."""
    return "NETBOX_POLL_INTERVAL: every {} {}".format(*every)


class Command(BaseCommand):
    help = "Seed the default theme, periodic tasks and an optional bootstrap administrator."

    def add_arguments(self, parser):
        parser.add_argument("--skip-tasks", action="store_true",
                            help="Do not create or update the periodic task schedule.")

    @transaction.atomic
    def handle(self, *args, **options):
        self._seed_branding()
        self._seed_nameserver_set()
        if not options["skip_tasks"]:
            self._seed_periodic_tasks()
        self._seed_bootstrap_admin()

    # ── theme ───────────────────────────────────────────────────────────────

    def _seed_branding(self):
        from apps.core.models import Branding

        if Branding.objects.exists():
            return
        Branding.objects.create(
            name="Default",
            is_active=True,
            product_name=os.environ.get("PRODUCT_NAME", "dnsmanager"),
            tagline="",
        )
        self.stdout.write("created the default theme")

    # ── nameservers ─────────────────────────────────────────────────────────

    def _seed_nameserver_set(self):
        """Turn the configured defaults into a real, editable nameserver set.

        Without this the environment's PDNS_DEFAULT_NAMESERVERS would be an
        invisible default that nobody can see or change in the interface —
        and the first thing an operator wants is to look at it.
        """
        from django.conf import settings

        from apps.zones.models import NameserverSet

        if NameserverSet.objects.exists():
            return
        nameservers = [ns for ns in settings.PDNS["default_nameservers"] if ns.strip()]
        if not nameservers:
            return

        from apps.zones.models import Nameserver

        nameserver_set = NameserverSet.objects.create(
            name="Default",
            description="Created from PDNS_DEFAULT_NAMESERVERS on first start.",
            is_default=True,
            soa_mail=settings.PDNS["default_soa_mail"],
        )
        for position, hostname in enumerate(nameservers):
            # "Prepared manually" is the only safe assumption: claiming a
            # secondary is provisioned automatically when nobody configured
            # that is how a zone ends up live nowhere.
            Nameserver.objects.create(
                nameserver_set=nameserver_set, hostname=hostname, position=position,
                provisioning=Nameserver.Provisioning.MANUAL,
            )
        self.stdout.write(f"created the default nameserver set ({len(nameservers)} nameservers)")

    # ── periodic work ───────────────────────────────────────────────────────

    def _seed_periodic_tasks(self):
        from django.conf import settings
        from django_celery_beat.models import PeriodicTask

        wanted = [
            # Catches zones created or deleted outside dnsmanager.
            ("dnsmanager: sync zone list", "zones.sync_zone_list", (15, "minutes"), {}),
            # Keeps serials and record counts in the zone list current.
            ("dnsmanager: refresh zone mirrors", "zones.refresh_mirrors",
             (10, "minutes"), {"limit": 200}),
            # Time-limited records. Also queues what falls due within the next
            # minute for its exact second.
            ("dnsmanager: apply record schedules", "records.apply_schedules",
             (1, "minutes"), {}),
            # Certificates: renewal runs daily and starts well before expiry, so a
            # failing renewal has several more chances before anything breaks.
            ("dnsmanager: renew certificates", "tls.renew_due", (1, "days"), {}),
            ("dnsmanager: check certificate expiry", "tls.check_expiry",
             (6, "hours"), {}),
            # Retries of failed notifications, and what never reached the queue.
            ("dnsmanager: send notifications", "notifications.queue_due",
             (1, "minutes"), {}),
            ("dnsmanager: remove expired sessions", "core.clear_sessions",
             (1, "days"), {}),
        ]
        if settings.NETBOX["enabled"] and settings.NETBOX["poll_interval"] > 0:
            minutes = max(1, settings.NETBOX["poll_interval"] // 60)
            wanted.append((IPAM_PULL, "ipam.pull_changes", (minutes, "minutes"), {}))
        else:
            # Removed rather than disabled: a disabled job is one somebody
            # switched off in the admin, and it would stay off when NetBox is
            # switched on again.
            PeriodicTask.objects.filter(name=IPAM_PULL).delete()

        ensured = 0
        for name, *definition in wanted:
            try:
                with transaction.atomic():
                    self._ensure_task(name, *definition)
                ensured += 1
            except Exception as exc:
                # The rows can be edited in the admin, also into something that
                # does not save. The application has to start all the same.
                self.stderr.write(self.style.ERROR(
                    f"periodic task '{name}' left as it is, please check it in the Django "
                    f"admin: {exc}"))
        self.stdout.write(f"ensured {ensured} periodic task(s)")

    def _ensure_task(self, name: str, task: str, every: tuple[int, str], kwargs: dict) -> None:
        """Create the job, or bring what belongs to the software up to date.

        When it runs, and whether, is the administrator's to change.
        """
        from django_celery_beat.models import PeriodicTask

        row = PeriodicTask.objects.filter(name=name).first() or PeriodicTask(name=name)
        wanted = {"task": task, "kwargs": json.dumps(kwargs)}
        if row.pk is None:
            wanted["interval"] = self._interval(*every)
        if name == IPAM_PULL:
            # Its interval comes from the environment, and follows it for as
            # long as it is the one that was set from there.
            current = (row.interval.every, row.interval.period) if row.interval else None
            # Versions before 1.0.0 set it at every start without a note, always
            # in minutes. What an administrator had chosen was lost then too.
            unnoted = bool(current) and current[1] == "minutes" and not row.description
            if unnoted and not row.enabled and row.last_run_at:
                # They also disabled the job while NetBox was off. Switched off
                # in the admin, it would have no last run: saving clears that.
                wanted["enabled"] = True
            if (row.pk is None or unnoted
                    or (current and row.description == _from_environment(current))):
                wanted |= {"interval": self._interval(*every),
                           "description": _from_environment(every)}
        changed = {key: value for key, value in wanted.items() if getattr(row, key) != value}
        if changed:
            for key, value in changed.items():
                setattr(row, key, value)
            row.save(**({} if row.pk is None else {"update_fields": [*changed]}))

    @staticmethod
    def _interval(every: int, period: str):
        from django_celery_beat.models import IntervalSchedule

        # Nothing in the table prevents two equal rows, and somebody may have
        # added one in the admin.
        return (IntervalSchedule.objects.filter(every=every, period=period).first()
                or IntervalSchedule.objects.create(every=every, period=period))

    # ── first administrator ─────────────────────────────────────────────────

    def _seed_bootstrap_admin(self):
        """Create the initial administrator, if the environment asks for one.

        Only ever creates — an existing account is left exactly as it is, so a
        rotated password in the environment cannot silently reset a real
        account, and a leftover variable cannot re-enable a disabled one. Nor
        does it create a second superuser with a well-known password after the
        first one was renamed or deleted.
        """
        username = os.environ.get("BOOTSTRAP_ADMIN_USERNAME", "").strip()
        password = os.environ.get("BOOTSTRAP_ADMIN_PASSWORD", "").strip()
        if not username or not password:
            return

        from django.contrib.auth.password_validation import validate_password
        from django.core.exceptions import ValidationError

        from apps.accounts.models import AuthProvider, User

        if User.objects.filter(username=username).exists():
            self.stdout.write(f"bootstrap administrator {username} already exists")
            return
        if User.objects.filter(is_superuser=True).exists():
            self.stdout.write("bootstrap administrator not created: there is a superuser already")
            return

        user = User(
            username=username,
            email=os.environ.get("BOOTSTRAP_ADMIN_EMAIL", ""),
            display_name=os.environ.get("BOOTSTRAP_ADMIN_NAME", username),
            auth_provider=AuthProvider.LOCAL,
            is_dns_admin=True,
            is_staff=True,
            is_superuser=True,
        )
        try:
            validate_password(password, user=user)
        except ValidationError as exc:
            # Reported, not raised: this runs on every start of the container,
            # and an error would only make it start over and over.
            self.stderr.write(self.style.ERROR(
                f"bootstrap administrator {username} NOT created, BOOTSTRAP_ADMIN_PASSWORD is "
                f"refused: {' '.join(exc.messages)} If the password you chose is a better one, "
                "it probably contains a $: Docker Compose replaces what follows it in .env. Put "
                "the value in single quotes and start again."
            ))
            return
        user.set_password(password)
        user.save()
        self.stdout.write(self.style.WARNING(
            f"created bootstrap administrator {username} — change the password and remove "
            "BOOTSTRAP_ADMIN_PASSWORD from the environment"
        ))
