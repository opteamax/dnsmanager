"""The seed command runs on every start, on an installation in use."""

import io
import logging
import os
from datetime import timedelta
from unittest import mock

from django.contrib.sessions.models import Session
from django.core.management import call_command
from django.test import SimpleTestCase, TestCase, override_settings
from django.utils import timezone
from django_celery_beat.models import CrontabSchedule, IntervalSchedule, PeriodicTask

from apps.accounts.models import User
from apps.core.tasks import clear_sessions

PULL = "ipam.pull_changes"


def seed(**environment):
    with mock.patch.dict(os.environ, environment):
        call_command("seed_dnsmanager", verbosity=0, stdout=io.StringIO())


def netbox(**conf):
    from django.conf import settings

    return override_settings(NETBOX={**settings.NETBOX, "enabled": True, "poll_interval": 300,
                                     **conf})


class PeriodicTaskTests(TestCase):
    def test_a_schedule_changed_in_the_admin_stays(self):
        seed()
        PeriodicTask.objects.filter(task="zones.refresh_mirrors").update(
            interval=IntervalSchedule.objects.create(every=2, period="hours"), enabled=False)
        PeriodicTask.objects.filter(task="tls.renew_due").delete()
        seed()
        task = PeriodicTask.objects.get(task="zones.refresh_mirrors")
        self.assertEqual((str(task.interval), task.enabled), ("every 2 hours", False))
        self.assertTrue(PeriodicTask.objects.get(task="tls.renew_due").enabled)

    def test_two_equal_intervals_do_not_stop_the_start(self):
        for _ in range(2):
            IntervalSchedule.objects.create(every=15, period="minutes")
        seed()
        self.assertTrue(PeriodicTask.objects.filter(task="zones.sync_zone_list").exists())

    def test_the_netbox_pull_follows_the_environment(self):
        with netbox():
            seed()
        with netbox(poll_interval=600):
            seed()
            self.assertEqual(PeriodicTask.objects.get(task=PULL).interval.every, 10)
            PeriodicTask.objects.filter(task=PULL).update(enabled=False)
            seed()
            self.assertFalse(PeriodicTask.objects.get(task=PULL).enabled)
        with netbox(enabled=False):
            seed()
            self.assertFalse(PeriodicTask.objects.filter(task=PULL).exists())
        with netbox():
            seed()
            self.assertTrue(PeriodicTask.objects.get(task=PULL).enabled)

    def test_any_schedule_somebody_chose_for_the_netbox_pull_stays(self):
        crontab = CrontabSchedule.objects.create(minute="*/20")
        hourly = IntervalSchedule.objects.create(every=1, period="hours")
        for chosen in ({"interval": None, "crontab": crontab}, {"interval": hourly},
                       {"interval": None, "crontab": crontab, "description": ""}):
            with self.subTest(chosen=chosen):
                PeriodicTask.objects.filter(task=PULL).delete()
                with netbox():
                    seed()
                task = PeriodicTask.objects.get(task=PULL)
                for key, value in chosen.items():
                    setattr(task, key, value)
                task.save()
                for seconds in (300, 600):
                    with netbox(poll_interval=seconds):
                        seed()
                task.refresh_from_db()
                self.assertEqual({key: getattr(task, key) for key in chosen}, chosen)

    def _pull_of_an_earlier_version(self, every=5, period="minutes", **fields):
        """The job as versions left it that did not note where its interval is from."""
        PeriodicTask.objects.filter(task=PULL).delete()
        task = PeriodicTask.objects.create(
            name="dnsmanager: pull IPAM changes", task=PULL, kwargs="{}",
            interval=IntervalSchedule.objects.create(every=every, period=period))
        PeriodicTask.objects.filter(pk=task.pk).update(**fields)
        return task

    def test_the_netbox_pull_follows_the_environment_after_an_upgrade(self):
        # The variable unchanged at first, and changed together with the upgrade.
        for steps in ((300, 600), (600, 300)):
            with self.subTest(steps=steps):
                task = self._pull_of_an_earlier_version()
                for seconds in steps:
                    with netbox(poll_interval=seconds):
                        seed()
                    task.refresh_from_db()
                    self.assertEqual((task.interval.every, task.interval.period),
                                     (seconds // 60, "minutes"))

    def test_what_only_an_administrator_can_have_set_stays_after_an_upgrade(self):
        crontab = CrontabSchedule.objects.create(minute="*/20")
        for fields in ({"every": 1, "period": "hours"}, {"description": "agreed with IPAM"},
                       {"interval": None, "crontab": crontab}):
            with self.subTest(fields=fields):
                task = self._pull_of_an_earlier_version(**fields)
                before = PeriodicTask.objects.values().get(pk=task.pk)
                with netbox(poll_interval=600):
                    seed()
                self.assertEqual(PeriodicTask.objects.values().get(pk=task.pk), before)

    def test_netbox_switched_on_together_with_an_upgrade(self):
        # Earlier versions disabled the job while NetBox was off, past save(),
        # which leaves the last run. Switched off in the admin there is none.
        for last_run_at, enabled in ((timezone.now(), True), (None, False)):
            with self.subTest(last_run_at=last_run_at):
                task = self._pull_of_an_earlier_version(enabled=False, last_run_at=last_run_at)
                with netbox():
                    seed()
                task.refresh_from_db()
                self.assertEqual(task.enabled, enabled)

    def test_a_broken_task_does_not_stop_the_start(self):
        seed()
        crontab = CrontabSchedule.objects.create()
        PeriodicTask.objects.filter(task="tls.renew_due").update(crontab=crontab, kwargs="{")
        PeriodicTask.objects.filter(task="tls.check_expiry").delete()
        errors = io.StringIO()
        with mock.patch.dict(os.environ, {"BOOTSTRAP_ADMIN_USERNAME": "admin",
                                          "BOOTSTRAP_ADMIN_PASSWORD": "a-long-Passphrase-42"}):
            call_command("seed_dnsmanager", stdout=io.StringIO(), stderr=errors)
        self.assertIn("renew certificates", errors.getvalue())
        self.assertTrue(PeriodicTask.objects.filter(task="tls.check_expiry").exists())
        self.assertTrue(User.objects.exists())

    def test_expired_sessions_are_removed(self):
        seed()
        self.assertTrue(PeriodicTask.objects.filter(task=clear_sessions.name).exists())
        now = timezone.now()
        for key, days in (("old", -1), ("new", 1)):
            Session.objects.create(session_key=key, expire_date=now + timedelta(days=days))
        clear_sessions()
        self.assertEqual([s.pk for s in Session.objects.all()], ["new"])


class BootstrapAdministratorTests(TestCase):
    def test_a_leftover_variable_creates_no_second_superuser(self):
        variables = {"BOOTSTRAP_ADMIN_USERNAME": "admin",
                     "BOOTSTRAP_ADMIN_PASSWORD": "a-long-Passphrase-42"}
        seed(**variables)
        self.assertTrue(User.objects.get().is_superuser)
        User.objects.update(username="jane")
        seed(**variables)
        self.assertEqual(User.objects.get().username, "jane")


    def test_a_password_cut_short_is_refused_with_the_likely_cause(self):
        errors = io.StringIO()
        variables = {"BOOTSTRAP_ADMIN_USERNAME": "admin", "BOOTSTRAP_ADMIN_PASSWORD": "Xy7"}
        with mock.patch.dict(os.environ, variables):
            call_command("seed_dnsmanager", stdout=io.StringIO(), stderr=errors)
        self.assertFalse(User.objects.exists())
        self.assertIn("single quotes", errors.getvalue())
        self.assertNotIn("Xy7", errors.getvalue())
        self.assertTrue(PeriodicTask.objects.exists())

    def test_createsuperuser_makes_an_account_that_can_use_the_application(self):
        with mock.patch.dict(os.environ, {"DJANGO_SUPERUSER_PASSWORD": "a-long-Passphrase-42"}):
            call_command("createsuperuser", username="first", email="first@example.com",
                         interactive=False, stdout=io.StringIO())
        user = User.objects.get()
        self.assertTrue(user.is_dns_admin and user.is_superuser)
        self.assertFalse(User.objects.create_user("second").is_dns_admin)


class LoggingTests(SimpleTestCase):
    def test_request_urls_are_not_logged(self):
        for name in ("urllib3.connectionpool", "urllib3.connection"):
            self.assertFalse(logging.getLogger(name).isEnabledFor(logging.WARNING))
