"""What the interface itself has to get right, beyond the services it calls."""

from datetime import timedelta
from unittest import mock

from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from apps.accounts.models import Group, User
from apps.core.exceptions import BackendError
from apps.core.models import AuditEntry
from apps.ipam.models import AddressSync
from apps.zones.models import (
    AccessLevel,
    Nameserver,
    NameserverSet,
    Zone,
    ZoneAssignment,
    ZoneImport,
    ZoneImportBatch,
)

INTERNAL = "http://pdns.internal.example:8081 refused"


class Base(TestCase):
    def setUp(self):
        self.admin = User.objects.create(username="admin", is_dns_admin=True)
        self.manager = User.objects.create(username="manager")
        self.zone = Zone.objects.create(name="example.com.")
        ZoneAssignment.objects.create(zone=self.zone, user=self.manager,
                                      level=AccessLevel.MANAGE)
        self.client.force_login(self.admin)


class RefusalPageTests(Base):
    def test_a_zone_without_access_does_not_exist_for_the_user(self):
        self.client.force_login(User.objects.create(username="stranger"))

        response = self.client.get(reverse("ui:zone_detail", args=[self.zone.pk]))

        self.assertEqual(response.status_code, 404)
        self.assertTemplateUsed(response, "error.html")

    def test_an_unknown_record_type_is_refused(self):
        response = self.client.get(reverse("ui:record_fields", args=[self.zone.pk]),
                                   {"type": "NONSENSE"})
        self.assertIn(response.status_code, (400, 404))

    def test_a_failing_export_hides_what_the_backend_said(self):
        self.client.force_login(self.manager)
        with mock.patch("apps.zones.services.export_zonefile",
                        side_effect=BackendError(INTERNAL)):
            response = self.client.get(reverse("ui:zone_export", args=[self.zone.pk]))

        self.assertEqual(response.status_code, 502)
        self.assertNotContains(response, "pdns.internal", status_code=502)


class BackendTextTests(Base):
    def _page(self):
        with mock.patch("apps.records.service.list_records", side_effect=BackendError(INTERNAL)):
            return self.client.get(reverse("ui:zone_detail", args=[self.zone.pk]))

    def test_only_an_administrator_reads_the_backends_own_words(self):
        self.assertContains(self._page(), "pdns.internal")
        self.client.force_login(self.manager)
        self.assertNotContains(self._page(), "pdns.internal")


class ZoneSettingsTests(Base):
    def test_a_manager_can_save_a_zone_that_allows_lua(self):
        self.zone.lua_records_enabled = True
        self.zone.save()
        self.client.force_login(self.manager)
        with mock.patch("apps.zones.services.get_transfer_settings", return_value={}):
            self.client.post(reverse("ui:zone_settings", args=[self.zone.pk]),
                             {"action": "settings", "description": "new text"})

        self.zone.refresh_from_db()
        self.assertEqual(self.zone.description, "new text")
        self.assertTrue(self.zone.lua_records_enabled)

    def test_unreadable_transfer_settings_offer_no_form_to_save(self):
        url = reverse("ui:zone_transfer_save", args=[self.zone.pk])
        with mock.patch("apps.zones.services.get_transfer_settings",
                        side_effect=BackendError(INTERNAL)):
            response = self.client.get(reverse("ui:zone_settings", args=[self.zone.pk]))
        self.assertNotContains(response, url)

        with mock.patch("apps.zones.services.get_transfer_settings", return_value={}):
            response = self.client.get(reverse("ui:zone_settings", args=[self.zone.pk]))
        self.assertContains(response, url)


class PtrRedirectTests(Base):
    def test_next_stays_on_this_site(self):
        for view in ("ui:ptr_save", "ui:ptr_delete"):
            with self.subTest(view=view), \
                    mock.patch("apps.records.ptr.delete_ptr"):
                response = self.client.post(reverse(view), {"next": "https://evil.example/"})
                self.assertEqual(response.url, reverse("ui:reverse_list"))


class ImportSelectionTests(Base):
    def setUp(self):
        super().setUp()
        self.batch = ZoneImportBatch.objects.create(created_by=self.admin,
                                                    state=ZoneImportBatch.State.PARSED)
        self.keep, self.drop = (
            ZoneImport.objects.create(batch=self.batch, zone_name=name, created_by=self.admin,
                                      state=ZoneImport.State.PARSED, selected=True)
            for name in ("a.example.", "b.example.")
        )
        self.url = reverse("ui:import_batch_apply", args=[self.batch.pk])

    def test_importing_uses_the_ticks_as_they_stand(self):
        seen = []

        def apply(_user, batch, **_kwargs):
            seen.extend(batch.imports.filter(selected=True))
            return batch

        with mock.patch("apps.zones.importer.start_bulk_import", side_effect=apply):
            self.client.post(self.url, {"selected": [str(self.keep.pk)]})
        self.assertEqual(seen, [self.keep])

    def test_the_import_button_belongs_to_the_form_with_the_ticks(self):
        page = self.client.get(reverse("ui:import_batch", args=[self.batch.pk]))
        self.assertContains(page, f'form="batch-form"\n          formaction="{self.url}"')

    def test_another_users_batch_cannot_be_applied(self):
        self.client.force_login(self.manager)
        response = self.client.post(self.url, {"selected": []})

        self.assertEqual(response.status_code, 404)
        self.drop.refresh_from_db()
        self.assertTrue(self.drop.selected)


class AccountAuditTests(Base):
    def test_granting_administrator_rights_is_recorded(self):
        self.client.post(reverse("ui:user_edit", args=[self.manager.pk]), {
            "username": "manager", "is_active": "on", "is_dns_admin": "on", "language": "en",
            "password1": "a-long-Passphrase-42",
        })

        entry = AuditEntry.objects.get(object_type="user", action="update")
        self.assertEqual(entry.actor, self.admin)
        self.assertFalse(entry.before["is_dns_admin"])
        self.assertTrue(entry.after["is_dns_admin"])
        self.assertNotIn("a-long-Passphrase-42", str(entry.after))

    def test_group_changes_and_memberships_are_recorded(self):
        self.client.post(reverse("ui:group_create"), {"name": "ops"})
        group = Group.objects.get(name="ops")
        url = reverse("ui:user_membership", args=[self.manager.pk])
        self.client.post(url, {"group_id": group.pk})
        self.client.post(url, {"group_id": group.pk})
        self.client.post(url, {"group_id": group.pk, "action": "remove"})

        self.assertEqual(
            list(AuditEntry.objects.order_by("pk").values_list("object_type", "action")),
            [("group", "create"), ("group_membership", "create"),
             ("group_membership", "delete")],
        )


class NameserverSetFormTests(Base):
    def test_a_refused_set_keeps_its_servers(self):
        nsset = NameserverSet.objects.create(name="Default")
        server = Nameserver.objects.create(nameserver_set=nsset, hostname="ns1.example.com.")

        response = self.client.post(reverse("ui:nameserver_set_edit", args=[nsset.pk]), {
            "name": "Renamed", "primary_role": nsset.primary_role,
            "servers-TOTAL_FORMS": "1", "servers-INITIAL_FORMS": "1",
            "servers-0-id": server.pk, "servers-0-hostname": server.hostname,
            "servers-0-provisioning": server.provisioning, "servers-0-position": "0",
            "servers-0-api_server_id": "localhost", "servers-0-DELETE": "on",
        })

        self.assertContains(response, "at least one nameserver")
        self.assertTrue(Nameserver.objects.filter(pk=server.pk).exists())
        nsset.refresh_from_db()
        self.assertEqual(nsset.name, "Default")


class ApiDocumentationTests(Base):
    def test_the_viewer_is_served_from_here_under_the_policy(self):
        response = self.client.get("/api/v2/docs")

        self.assertEqual(response.status_code, 200)
        self.assertNotContains(response, "cdn.")
        self.assertIn("script-src 'self'", response["Content-Security-Policy"])


class BackgroundWorkTests(Base):
    """Pages of work that goes on after the request."""

    def test_a_running_import_shows_its_progress_and_reloads(self):
        batch = ZoneImportBatch.objects.create(
            created_by=self.admin, state=ZoneImportBatch.State.APPLYING,
            last_activity_at=timezone.now())
        for name, state in (("a.example.", ZoneImport.State.APPLIED),
                            ("b.example.", ZoneImport.State.PARSED)):
            ZoneImport.objects.create(batch=batch, zone_name=name, created_by=self.admin,
                                      state=state, selected=True)
        url = reverse("ui:import_batch", args=[batch.pk])

        page = self.client.get(url)
        self.assertContains(page, "1 of 2 zones done")
        self.assertContains(page, 'http-equiv="refresh"')
        self.assertNotContains(page, "Import selected zones")

        ZoneImportBatch.objects.filter(pk=batch.pk).update(
            last_activity_at=timezone.now() - timedelta(days=1))
        page = self.client.get(url)
        self.assertContains(page, "was interrupted")
        self.assertNotContains(page, 'http-equiv="refresh"')
        self.assertContains(page, "Import selected zones")

    def test_carrying_on_keeps_the_selection(self):
        batch = ZoneImportBatch.objects.create(
            created_by=self.admin, state=ZoneImportBatch.State.APPLYING)
        left = ZoneImport.objects.create(batch=batch, zone_name="a.example.", selected=True,
                                         created_by=self.admin, state=ZoneImport.State.PARSED)
        with mock.patch("apps.zones.importer.start_bulk_import", return_value=batch):
            self.client.post(reverse("ui:import_batch_apply", args=[batch.pk]))
        left.refresh_from_db()
        self.assertTrue(left.selected)

    def test_applying_a_set_runs_in_the_background(self):
        nameserver_set = NameserverSet.objects.create(name="public")
        with (mock.patch("apps.zones.tasks.apply_nameserver_set_to_zones.delay") as delay,
              self.captureOnCommitCallbacks(execute=True)):
            page = self.client.post(
                reverse("ui:nameserver_set_apply", args=[nameserver_set.pk]), follow=True)
        delay.assert_called_once()
        self.assertContains(page, "applying: 0 of 0")
        self.assertContains(page, 'http-equiv="refresh"')

    def test_a_roll_out_whose_worker_died_is_not_shown_as_running(self):
        NameserverSet.objects.create(name="public", rollout={
            "run": "x", "state": "running", "total": 3, "applied": 1, "failed": [],
            "active_at": (timezone.now() - timedelta(days=1)).isoformat()})
        page = self.client.get(reverse("ui:nameserver_sets"))
        self.assertContains(page, "interrupted")
        self.assertNotContains(page, 'http-equiv="refresh"')


class FollowUpMessageTests(Base):
    """What the services answer has to arrive on the page."""

    def test_a_queued_forward_record_is_not_called_created(self):
        answer = {"applied": True, "zone_display": "2.0.192.in-addr.arpa",
                  "forward": {"status": "queued", "detail": "waits for approval"}}
        with mock.patch("apps.records.ptr.set_ptr", return_value=answer):
            page = self.client.post(reverse("ui:ptr_save"), {
                "address": "192.0.2.1", "hostname": "a.example.com", "ttl": "3600",
                "create_forward": "on"}, follow=True)
        self.assertContains(page, "waits for approval")
        self.assertNotContains(page, "was created")

    def test_a_queued_removal_is_not_called_removed(self):
        with mock.patch("apps.records.ptr.delete_ptr", return_value={"applied": False}):
            page = self.client.post(reverse("ui:ptr_delete"), {"address": "192.0.2.1"},
                                    follow=True)
        self.assertContains(page, "Queued for approval")
        self.assertNotContains(page, "PTR removed")

    def test_the_chosen_algorithm_reaches_the_rollover(self):
        with mock.patch("apps.dnssec.service.start_rollover") as start:
            self.client.post(reverse("ui:dnssec_rollover", args=[self.zone.pk]),
                             {"action": "start", "kind": "algorithm", "algorithm": "ed25519"})
        self.assertEqual(start.call_args.kwargs, {"kind": "algorithm", "algorithm": "ed25519"})

    def test_an_ipam_conflict_can_be_marked_as_seen(self):
        row = AddressSync.objects.create(address="192.0.2.1", conflict=True,
                                         conflict_detail="both changed")
        page = self.client.get(reverse("ui:ipam_status"))
        self.assertContains(page, "both changed")
        self.client.post(reverse("ui:ipam_conflict_seen", args=[row.pk]))
        row.refresh_from_db()
        self.assertFalse(row.conflict)

        self.client.force_login(self.manager)
        row.conflict = True
        row.save()
        self.client.post(reverse("ui:ipam_conflict_seen", args=[row.pk]))
        row.refresh_from_db()
        self.assertTrue(row.conflict)


def test_no_template_comment_ends_up_on_the_page():
    """``{# … #}`` is a comment on a single line only; a longer one is printed."""
    import re
    from pathlib import Path

    from django.conf import settings

    templates = [p for d in settings.TEMPLATES[0]["DIRS"] for p in Path(d).rglob("*.html")]
    assert templates
    leaking = [
        str(path)
        for path in templates
        if any(re.search(r"\{#(?!.*#\})", line) for line in path.read_text().splitlines())
    ]
    assert leaking == []
