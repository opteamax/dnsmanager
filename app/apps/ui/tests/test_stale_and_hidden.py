"""Pages that must not lose a filter, a value or a request, or say too much."""

from unittest import mock

from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from apps.accounts.middleware import SESSION_KEY
from apps.accounts.models import Group, User
from apps.core.models import AuditEntry
from apps.records import service
from apps.records.tests.test_service import Stubbed, rrset
from apps.ui.forms import BrandingForm
from apps.zones.models import (
    AccessLevel,
    ChangeRequest,
    NameserverSet,
    Zone,
    ZoneAssignment,
)


class Base(Stubbed, TestCase):
    def setUp(self):
        super().setUp()
        self.client.force_login(self.admin)

    def shown(self, response):
        return [str(message) for message in response.context["messages"]]


class ListTests(Base):
    def test_paging_keeps_the_filter(self):
        Zone.objects.bulk_create(Zone(name=f"foo{n}.example.net.") for n in range(60))
        response = self.client.get(reverse("ui:zone_list"), {"q": "foo", "kind": "all"})
        self.assertContains(response, 'href="?q=foo&amp;kind=all&amp;page=2"')
        AuditEntry.objects.bulk_create(
            AuditEntry(action="update", object_type="record", zone="example.com.", summary="x")
            for _number in range(120))
        response = self.client.get(reverse("ui:audit"), {"zone": "example", "page": 2})
        self.assertContains(response, 'href="?zone=example&amp;page=1"')

    def test_an_open_request_stays_listed_when_approval_is_switched_off(self):
        ChangeRequest.objects.create(zone=self.zone, summary="Add www", operations=[],
                                     requested_by=self.editor)
        self.assertContains(self.client.get(reverse("ui:approvals")), "Add www")
        self.assertEqual(self.client.get(reverse("ui:zone_list")).context["pending_count"], 1)
        # Somebody who may not decide it still does not see it.
        reader = User.objects.create(username="reader")
        ZoneAssignment.objects.create(zone=self.zone, user=reader, level=AccessLevel.READ)
        self.client.force_login(reader)
        self.assertNotContains(self.client.get(reverse("ui:approvals")), "Add www")

    def test_only_administrators_read_why_something_failed(self):
        for success, detail in ((False, "http://pdns.internal.example refused"),
                                (True, "looks good")):
            AuditEntry.objects.create(action="error", object_type="record", success=success,
                                      zone="example.com.", summary="x", detail=detail)
        self.assertContains(self.client.get(reverse("ui:audit")), "pdns.internal")
        self.client.force_login(self.editor)
        response = self.client.get(reverse("ui:audit"))
        self.assertNotContains(response, "pdns.internal")
        self.assertContains(response, "DNS administrators can see the reason")
        self.assertContains(response, "looks good")

    def test_whoever_can_open_a_change_sees_why_it_failed(self):
        def page(user, error):
            change = ChangeRequest.objects.create(
                zone=self.zone, summary="x", operations=[], requested_by=self.editor,
                state=ChangeRequest.State.FAILED, error=error, reviewed_by=self.approver)
            self.client.force_login(user)
            return self.client.get(reverse("ui:approval_detail", args=[change.pk]))

        manager = User.objects.create(username="manager")
        ZoneAssignment.objects.create(zone=self.zone, user=manager, level=AccessLevel.MANAGE)
        reviewer = User.objects.create(username="reviewer")
        ZoneAssignment.objects.create(zone=self.zone, user=reviewer, level=AccessLevel.APPROVE)
        # Requests of earlier versions hold what PowerDNS said, internal addresses included.
        own, raw = "CNAME in the way", "PowerDNS unreachable: http://pdns.internal.example"
        for user, error, hidden in ((self.editor, own, False), (reviewer, own, False),
                                    (reviewer, raw, True), (manager, own, False),
                                    (self.admin, own, False), (self.editor, raw, True),
                                    (manager, raw, True), (self.admin, raw, False)):
            with self.subTest(user=user, error=error):
                response = page(user, error)
                (self.assertNotContains if hidden else self.assertContains)(response, error)
                (self.assertContains if hidden else self.assertNotContains)(
                    response, "can see the reason")

    def test_entries_of_a_source_that_is_gone_are_still_shown(self):
        AuditEntry.objects.create(action="update", object_type="record", source="compat",
                                  zone="example.com.", summary="long ago")
        response = self.client.get(reverse("ui:audit"), {"zone": "example", "action": "update"})
        self.assertContains(response, "long ago")
        self.assertContains(response, "compat")


class SerialTests(Base):
    def test_the_secondaries_page_shows_the_serial_they_were_compared_with(self):
        server = NameserverSet.objects.create(name="Main").servers.create(
            hostname="ns1.example.net.")
        self.zone.slave_states.create(nameserver=server, serial=2026122117,
                                      primary_serial=2026122117)
        Zone.objects.filter(pk=self.zone.pk).update(serial=2026122115)
        response = self.client.get(reverse("ui:zone_secondaries", args=[self.zone.pk]))
        self.assertEqual(response.context["serial"], 2026122117)
        self.assertNotContains(response, "2026122115")


class AccountTests(Base):
    def test_the_groups_of_a_superuser_are_changed_by_superusers_only(self):
        root = User.objects.create(username="root", is_superuser=True, is_dns_admin=True)
        group = Group.objects.create(name="Network")
        url = reverse("ui:user_membership", args=[root.pk])
        for actor, status, members in ((self.admin, 403, 0), (root, 302, 1)):
            self.client.force_login(actor)
            response = self.client.post(url, {"group_id": group.pk, "action": "add"})
            self.assertEqual((response.status_code, group.memberships.count()),
                             (status, members))
        self.client.force_login(self.admin)
        self.client.post(url, {"group_id": group.pk, "action": "remove"})
        self.assertEqual(group.memberships.count(), 1)

    def test_the_account_page_offers_to_replace_the_second_factor(self):
        setup = reverse("accounts:totp_setup")
        User.objects.filter(pk=self.admin.pk).update(totp_secret_encrypted="x",
                                                     totp_confirmed_at=timezone.now())
        self.admin.refresh_from_db()
        session = self.client.session
        session[SESSION_KEY] = self.admin.factor_marker
        session.save()
        page = self.client.get(reverse("ui:profile"))
        self.assertContains(page, "Remove second factor")
        self.assertContains(page, setup)


class SettingsTests(Base):
    def setUp(self):
        super().setUp()
        self.set = NameserverSet.objects.create(name="Main")
        Zone.objects.filter(pk=self.zone.pk).update(
            approval_required=True, description="keep", nameserver_set=self.set)
        patcher = mock.patch("apps.zones.services.get_transfer_settings", return_value={})
        patcher.start()
        self.addCleanup(patcher.stop)

    def post(self, **data):
        return self.client.post(reverse("ui:zone_settings", args=[self.zone.pk]), data,
                                follow=True)

    def test_a_refused_assignment_leaves_the_policy_form_as_stored(self):
        form = self.post(action="assign", target="u:0", level="edit").context["form"]
        self.assertIn("checked", str(form["approval_required"]))
        self.assertEqual((form["description"].value(), form["nameserver_set"].value()),
                         ("keep", self.set.pk))

    def test_what_would_not_be_stored_is_refused(self):
        kept = {"action": "settings", "description": "new", "approval_required": "on"}
        self.assertContains(self.post(**kept, nameserver_set=""),
                            "cannot give up its nameserver set")
        self.zone.refresh_from_db()
        self.assertEqual((self.zone.description, self.zone.nameserver_set), ("keep", self.set))

    def test_ns_records_are_rewritten_only_from_a_set(self):
        rewrite = {"action": "settings", "approval_required": "on", "update_ns_records": "on"}
        with mock.patch("apps.ui.views.zone_services.update_zone_settings") as save:
            self.post(**rewrite, nameserver_set=self.set.pk)
            self.assertTrue(save.call_args.kwargs["update_ns_records"])
            save.reset_mock()
            type(self.zone).objects.update(nameserver_set=None)
            self.assertContains(self.post(**rewrite, nameserver_set=""),
                                "Choose the nameserver set the NS records")
            save.assert_not_called()

    def test_a_dnssec_form_with_errors_says_so(self):
        response = self.client.post(reverse("ui:dnssec_enable", args=[self.zone.pk]), {
            "algorithm": "ECDSAP256SHA256", "key_style": "csk", "nsec3_iterations": 9999},
            follow=False)
        with mock.patch("apps.dnssec.service.zone_status", return_value={"enabled": False}):
            page = self.client.get(response["Location"])
        self.assertIn("NSEC3 iterations", self.shown(page)[0])


class CommentTests(Base):
    """An empty comment field means "remove it" only where one was shown."""

    def passed(self, function, url, **data):
        with mock.patch.object(service, function, return_value={"applied": True}) as called:
            self.client.post(url, {"type": "A", "name": "www", "ttl": 3600,
                                   "f_address": "192.0.2.1", **data})
        return called.call_args.kwargs["comment"]

    def test_emptying_the_comment_removes_it(self):
        self.pdns.rrsets.append(rrset("www.example.com.", "A", "192.0.2.1", comment="old"))
        edit = reverse("ui:record_edit", args=[
            self.zone.pk, self.ref("www.example.com.", "A", "192.0.2.1")])
        self.assertContains(self.client.get(edit), 'name="initial-comment" value="old"')
        cases = (({"comment": "", "initial-comment": "old"}, ""),
                 ({"comment": "", "initial-comment": ""}, None),
                 ({"comment": "old", "initial-comment": "old"}, "old"))
        for data, expected in cases:
            self.assertEqual(self.passed("update_record", edit, **data), expected)
        create = reverse("ui:record_create", args=[self.zone.pk])
        self.assertIsNone(self.passed("add_record", create, comment=""))


def test_the_logo_fields_name_formats_they_take():
    assert "SVG" not in " ".join(str(f.help_text) for f in BrandingForm().fields.values())
