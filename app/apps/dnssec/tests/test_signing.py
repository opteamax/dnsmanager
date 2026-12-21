"""Signing, unsigning and adding keys: no request may leave a zone half done."""

from datetime import timedelta
from io import StringIO
from unittest import mock

from django.core.management import call_command
from django.utils import timezone

from apps.accounts.models import User
from apps.core.exceptions import BackendError, Conflict, PermissionDenied, ValidationFailed
from apps.core.models import AuditEntry
from apps.dnssec import service
from apps.dnssec.models import DelegationState
from apps.dnssec.tests.test_rollover import Base
from apps.zones.models import AccessLevel, ZoneAssignment


class SigningTests(Base):
    def enable(self, **options):
        return service.enable_dnssec(self.user, self.zone, **options)

    def test_bad_nsec3_settings_are_refused_before_the_zone_is_signed(self):
        for options in ({"nsec3_salt": "zz"}, {"nsec3_salt": "abc"}, {"nsec3_iterations": 101},
                        {"nsec3_iterations": -1}):
            with self.subTest(options), self.assertRaises(ValidationFailed):
                self.enable(nsec3=True, **options)
            self.assertEqual(self.keys(), {})

    def test_a_failure_halfway_leaves_the_zone_unsigned(self):
        create = self.pdns.create_cryptokey

        def second_fails(zone, **options):
            create(zone, **options)     # the answer is lost, the key is not
            if len(self.pdns.keys) == 2:
                raise BackendError("timeout")

        with (mock.patch.object(self.pdns, "create_cryptokey", second_fails),
              self.assertRaises(BackendError)):
            self.enable(key_style="split")
        self.assertEqual(self.keys(), {})

        with (mock.patch.object(self.pdns, "update_zone", side_effect=BackendError("no")),
              self.assertRaises(BackendError)):
            self.enable()
        self.assertEqual(self.keys(), {})
        self.zone.refresh_from_db()
        self.assertFalse(self.zone.dnssec_enabled)
        self.enable()

    def test_narrow_does_not_switch_opt_out_on(self):
        with mock.patch.object(self.pdns, "update_zone") as update:
            self.enable(nsec3=True, nsec3_narrow=True)
        self.assertEqual(update.call_args.kwargs["nsec3param"], "1 0 0 -")
        self.assertTrue(update.call_args.kwargs["nsec3narrow"])

    def test_signing_without_nsec3_does_not_inherit_it(self):
        """PowerDNS keeps the setting of an earlier signing."""
        with mock.patch.object(self.pdns, "update_zone") as update:
            self.enable()
        self.assertEqual(update.call_args.kwargs["nsec3param"], "")


class UnsigningTests(Base):
    def withdraw(self):
        self.sign()
        service.record_ds_confirmation(self.user, self.zone, ds_records=[])

    def test_resolvers_get_the_time_to_forget_the_ds(self):
        self.withdraw()
        with self.assertRaisesMessage(Conflict, "48 hour(s)"):
            service.disable_dnssec(self.user, self.zone)
        # Recording the same again does not start the wait again.
        DelegationState.objects.update(ds_withdrawn_at=timezone.now() - timedelta(hours=49))
        service.record_ds_confirmation(self.user, self.zone, ds_records=[])
        service.disable_dnssec(self.user, self.zone)
        self.assertEqual(self.keys(), {})

    def test_only_a_dns_administrator_may_skip_the_wait(self):
        self.withdraw()
        manager = User.objects.create(username="manager")
        ZoneAssignment.objects.create(zone=self.zone, user=manager, level=AccessLevel.MANAGE)
        with self.assertRaises(PermissionDenied):
            service.disable_dnssec(manager, self.zone, force=True)
        self.assertEqual(self.keys(), {1: "AP"})

        service.disable_dnssec(self.user, self.zone, force=True)
        self.assertEqual(self.keys(), {})
        self.assertTrue(AuditEntry.objects.filter(
            object_type="dnssec").order_by("pk").last().after["forced"])

    def test_the_override_is_for_the_wait_only(self):
        self.sign()
        with self.assertRaises(Conflict):
            service.disable_dnssec(self.user, self.zone, force=True)

    def test_a_zone_that_never_had_a_ds_need_not_wait(self):
        service.enable_dnssec(self.user, self.zone)
        service.record_ds_confirmation(self.user, self.zone, ds_records=[])
        service.disable_dnssec(self.user, self.zone)


class AddKeyTests(Base):
    def add(self, **options):
        return service.add_key(self.user, self.zone, **options)

    def test_a_new_key_does_not_take_over_signing(self):
        self.sign()
        for published in (False, True):
            with self.subTest(published=published), self.assertRaises(Conflict):
                self.add(keytype="zsk", active=True, published=published)
        self.assertEqual(self.keys(), {1: "AP"})

        key = self.add(keytype="zsk")
        with self.assertRaisesMessage(Conflict, "24 hours"):
            service.set_key_state(self.user, self.zone, key["id"], active=True)
        service.set_key_state(self.user, self.zone, key["id"], active=True, force=True)
        self.assertEqual(self.keys(), {1: "AP", 2: "AP"})

    def test_the_override_does_not_allow_an_unpublished_signer(self):
        self.sign()
        key = self.add(keytype="zsk", published=False)
        with self.assertRaises(Conflict):
            service.set_key_state(self.user, self.zone, key["id"], active=True, force=True)

    def test_a_key_that_signs_next_to_the_others_is_fine(self):
        self.sign("split")
        self.add(keytype="zsk", active=True)
        self.add(keytype="ksk", active=True)
        self.assertEqual(set(self.keys().values()), {"AP"})

    def test_an_unsigned_zone_is_not_signed_through_the_back_door(self):
        with self.assertRaises(Conflict):
            self.add(keytype="csk", active=True)
        self.assertEqual(self.keys(), {})


class LockTests(Base):
    def test_every_key_change_holds_the_zone(self):
        self.sign("split")
        actions = {
            "add": lambda: service.add_key(self.user, self.zone, keytype="zsk"),
            "state": lambda: service.set_key_state(self.user, self.zone, 3, published=False),
            "delete": lambda: service.delete_key(self.user, self.zone, 3),
            "start": lambda: self.start("zsk"),
            "cancel": lambda: service.cancel_rollover(self.user, self.zone.rollovers.get()),
            "disable": lambda: service.disable_dnssec(self.user, self.zone),
            "enable": lambda: service.enable_dnssec(self.user, self.zone),
        }
        for name, action in actions.items():
            if name == "disable":
                DelegationState.objects.all().delete()
            with self.subTest(name), mock.patch.object(
                    service, "_changing_keys", wraps=service._changing_keys) as lock:
                action()
                lock.assert_called_once()


class FixOptOutTests(Base):
    def test_only_narrow_zones_are_changed_unless_named(self):
        zones = {"a.example.com.": ("1 1 0 -", True), "b.example.com.": ("1 1 0 ab", False),
                 "c.example.com.": ("1 0 0 -", True)}
        client = mock.Mock()
        client.list_zones.return_value = [{"name": name, "dnssec": True} for name in zones]
        client.get_zone.side_effect = lambda name, **_kw: {
            "nsec3param": zones[name][0], "nsec3narrow": zones[name][1]}
        path = "apps.dnssec.management.commands.fix_nsec3_optout.get_client"
        with mock.patch(path, return_value=client):
            call_command("fix_nsec3_optout", stdout=StringIO())
            client.update_zone.assert_not_called()
            call_command("fix_nsec3_optout", "--fix", stdout=StringIO())
            client.update_zone.assert_called_once_with(
                "a.example.com.", nsec3param="1 0 0 -", nsec3narrow=True)
            call_command("fix_nsec3_optout", "b.example.com", "--fix", stdout=StringIO())
            client.update_zone.assert_called_with(
                "b.example.com.", nsec3param="1 0 0 ab", nsec3narrow=False)
