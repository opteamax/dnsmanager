"""Zones PowerDNS has lost, and work that is overtaken while it runs."""

from datetime import timedelta
from unittest import mock

from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from apps.accounts.models import User
from apps.api.v2 import _without_backend_errors
from apps.core.exceptions import BackendError, Conflict, ValidationFailed
from apps.zones import importer, services, slaves
from apps.zones.models import (
    AccessLevel,
    Nameserver,
    NameserverSet,
    Zone,
    ZoneAssignment,
    ZoneImport,
    ZoneImportBatch,
)

from . import test_import, test_zone_lifecycle


class ImportBase(test_import.Base):
    def batch(self, files):
        return importer.stage_bulk_import(self.admin, filename="zones.zip",
                                          data=test_import._zip(files))


class RestoreTests(ImportBase):
    """PowerDNS came back empty, and the operator has the zone files."""

    def setUp(self):
        super().setUp()
        self.lost = Zone.objects.create(name="lost.example.", missing_since=timezone.now())
        self.owner = User.objects.create(username="owner")
        ZoneAssignment.objects.create(zone=self.lost, user=self.owner, level=AccessLevel.EDIT)

    def test_an_archive_brings_lost_zones_back_with_their_settings(self):
        batch = self.batch({"a.example": test_import.HEAD, "lost.example": test_import.HEAD})
        self.assertEqual(set(batch.imports.values_list("zone_name", "create_zone")),
                         {("a.example.", True), ("lost.example.", True)})

        importer.apply_bulk_import(self.admin, batch)

        self.assertEqual(batch.imports.filter(state=ZoneImport.State.APPLIED).count(), 2)
        self.lost.refresh_from_db()
        self.assertIsNone(self.lost.missing_since)
        self.assertTrue(self.lost.assignments.filter(user=self.owner).exists())
        self.assertIn("lost.example.", self.pdns.zones)

    def test_a_loss_the_sync_has_not_seen_yet_is_noticed(self):
        Zone.objects.update(missing_since=None)
        record = importer.stage_import(self.admin, zone_name="lost.example",
                                       content=test_import.HEAD)
        importer.apply_import(self.admin, record)
        self.assertEqual(record.state, ZoneImport.State.APPLIED)

    def test_a_restore_that_fails_keeps_the_settings(self):
        record = importer.stage_import(self.admin, zone_name="lost.example",
                                       content=test_import.HEAD)
        with (mock.patch("apps.records.service.apply_operations", side_effect=BackendError("x")),
              self.assertRaises(BackendError)):
            importer.apply_import(self.admin, record)
        self.lost.refresh_from_db()
        self.assertIsNotNone(self.lost.missing_since)
        self.assertTrue(self.lost.assignments.exists())
        self.assertNotIn("lost.example.", self.pdns.zones)

    def test_a_restore_does_not_walk_past_approval(self):
        Zone.objects.update(approval_required=True)
        record = importer.stage_import(self.admin, zone_name="lost.example",
                                       content=test_import.HEAD)
        with self.assertRaises(ValidationFailed):
            importer.apply_import(self.admin, record)
        self.assertNotIn("lost.example.", self.pdns.zones)

    def test_creating_a_lost_zone_again_keeps_its_settings(self):
        zone = services.create_zone(self.admin, "lost.example")
        self.assertEqual(zone.pk, self.lost.pk)
        self.assertIsNone(zone.missing_since)
        with self.assertRaises(Conflict):
            services.create_zone(self.admin, "lost.example")

    def test_secondaries_hear_of_an_imported_zone_when_it_is_complete(self):
        NameserverSet.objects.create(name="default", is_default=True)
        record = importer.stage_import(self.admin, zone_name="new.example",
                                       content=test_import.HEAD + "www A 192.0.2.1\n")
        seen = []

        def provision(zone, *, actor=None):
            seen.append(any(r["name"] == "www.new.example."
                            for r in self.pdns.get_zone(zone.name)["rrsets"]))

        with mock.patch("apps.zones.slaves.provision_zone", side_effect=provision):
            importer.apply_import(self.admin, record)
        self.assertEqual(seen, [True])


class OvertakenBatchTests(ImportBase):
    def _running(self, *names, user=None):
        batch = self.batch(dict.fromkeys(names, test_import.HEAD))
        importer.start_bulk_import(user or self.admin, batch)
        return batch

    def test_an_interrupted_batch_with_nothing_left_can_be_closed(self):
        batch = self._running("a.example")
        importer.apply_import(self.admin, batch.imports.get())
        ZoneImportBatch.objects.update(last_activity_at=timezone.now() - timedelta(hours=1))
        batch.refresh_from_db()
        self.assertEqual(importer.apply_bulk_import(self.admin, batch).state,
                         ZoneImportBatch.State.APPLIED)

    def test_an_old_tab_does_not_change_a_running_batch(self):
        batch = self._running("a.example", "b.example")
        self.client.force_login(self.admin)
        for view in ("ui:import_batch_apply", "ui:import_batch_select"):
            self.client.post(reverse(view, args=[batch.pk]), {"selected": []})
        self.assertEqual(batch.imports.filter(selected=True).count(), 2)

    def test_a_refusal_before_the_claim_does_not_repeat_for_ever(self):
        other = User.objects.create(username="other", is_dns_admin=True)
        batch = self._running("a.example", user=other)
        ZoneImport.objects.update(state=ZoneImport.State.APPLYING,
                                  claimed_at=timezone.now() - timedelta(hours=1))
        User.objects.filter(pk=other.pk).update(is_dns_admin=False)
        other.refresh_from_db()
        with mock.patch("apps.zones.importer.apply_import",
                        side_effect=importer.apply_import) as apply:
            self.assertIsNone(importer.continue_bulk_import(batch.pk, other, seconds=1))
        self.assertEqual(apply.call_count, 1)


class OldSecondaryTests(test_zone_lifecycle.Base):
    def setUp(self):
        super().setUp()
        self.old = test_zone_lifecycle._set("old", "old.example.net")
        self.new = test_zone_lifecycle._set("new", "new.example.net")
        self.zone = services.create_zone(self.admin, "example.com", nameserver_set=self.old)
        services.apply_nameserver_set(self.admin, self.zone, self.new)
        self.remote = self.secondary("old.example.net")

    def test_a_server_that_still_has_zones_is_not_forgotten(self):
        with self.assertRaises(Conflict):
            services.delete_nameserver_set(self.admin, self.old)

        self.pdns.replace_rrset("example.com.", "example.com.", "NS", 3600,
                                [{"content": "new.example.net."}])
        slaves.provision_zone(self.zone)
        self.assertNotIn("example.com.", self.remote.zones)
        services.delete_nameserver_set(self.admin, self.old)

    def test_a_server_that_is_gone_for_good_can_be_let_go(self):
        Nameserver.objects.filter(nameserver_set=self.old).update(
            provisioning=Nameserver.Provisioning.MANUAL)
        services.delete_nameserver_set(self.admin, self.old)

    def test_readers_do_not_see_why_a_removal_failed(self):
        self.pdns.replace_rrset("example.com.", "example.com.", "NS", 3600,
                                [{"content": "new.example.net."}])
        self.remote.fail = {"delete_zone": BackendError("unreachable: https://10.1.2.3:8081")}
        slaves.provision_zone(self.zone)
        rows = [{"state": s.state, "message": s.message} for s in self.zone.slave_states.all()]
        self.assertNotIn("10.1.2.3", str(_without_backend_errors(
            User.objects.create(username="reader"), self.zone, rows)))


class RolloutProgressTests(TestCase):
    def test_saving_a_set_does_not_turn_back_its_roll_out(self):
        nameserver_set = NameserverSet.objects.create(name="set", rollout={"state": "running"})
        NameserverSet.objects.update(rollout={"state": "done"})
        nameserver_set.description = "changed"
        nameserver_set.save()
        nameserver_set.refresh_from_db()
        self.assertEqual((nameserver_set.description, nameserver_set.rollout),
                         ("changed", {"state": "done"}))
