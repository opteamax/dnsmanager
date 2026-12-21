"""Access rules, tested from both directions: what is allowed and what is not."""

from django.test import TestCase

from apps.accounts.models import Group, GroupMembership, User
from apps.core.exceptions import NotFound, PermissionDenied
from apps.zones.models import AccessLevel, ChangeRequest, Zone, ZoneAssignment
from apps.zones.permissions import (
    can_edit_record_type,
    effective_level,
    get_zone,
    has_level,
    pending_review_zones,
    require,
    visible_zones,
)


class PermissionTests(TestCase):
    def setUp(self):
        self.zone = Zone.objects.create(name="example.com.")
        self.other = Zone.objects.create(name="other.example.")
        self.admin = User.objects.create(username="admin", is_dns_admin=True)
        self.editor = User.objects.create(username="editor")
        self.reader = User.objects.create(username="reader")
        self.reviewer = User.objects.create(username="reviewer")
        self.stranger = User.objects.create(username="stranger")

        self.group = Group.objects.create(name="hostmasters")
        GroupMembership.objects.create(user=self.editor, group=self.group)
        ZoneAssignment.objects.create(zone=self.zone, group=self.group, level=AccessLevel.EDIT)
        ZoneAssignment.objects.create(zone=self.zone, user=self.reader, level=AccessLevel.READ)
        ZoneAssignment.objects.create(zone=self.zone, user=self.reviewer,
                                      level=AccessLevel.APPROVE)

    def test_admin_manages_every_zone(self):
        self.assertEqual(effective_level(self.admin, self.other), AccessLevel.MANAGE)

    def test_group_membership_grants_access(self):
        self.assertTrue(has_level(self.editor, self.zone, AccessLevel.EDIT))

    def test_edit_implies_read(self):
        self.assertTrue(has_level(self.editor, self.zone, AccessLevel.READ))

    def test_read_does_not_imply_edit(self):
        self.assertFalse(has_level(self.reader, self.zone, AccessLevel.EDIT))

    def test_approve_does_not_imply_edit(self):
        # Separation of duties: a reviewer who cannot edit is the entire point.
        self.assertTrue(has_level(self.reviewer, self.zone, AccessLevel.APPROVE))
        self.assertFalse(has_level(self.reviewer, self.zone, AccessLevel.EDIT))

    def test_unassigned_user_sees_nothing(self):
        self.assertIsNone(effective_level(self.stranger, self.zone))
        self.assertEqual(list(visible_zones(self.stranger)), [])

    def test_visible_zones_excludes_unassigned_zones(self):
        self.assertEqual([z.name for z in visible_zones(self.editor)], ["example.com."])

    def test_require_raises_for_missing_level(self):
        with self.assertRaises(PermissionDenied):
            require(self.reader, self.zone, AccessLevel.EDIT)

    def test_a_hidden_zone_answers_like_a_missing_one(self):
        texts = set()
        for call in (lambda: get_zone(self.stranger, self.zone.pk),
                     lambda: get_zone(self.stranger, self.zone.pk, AccessLevel.MANAGE),
                     lambda: require(self.stranger, self.zone, AccessLevel.EDIT),
                     lambda: get_zone(self.stranger, 4711)):
            with self.assertRaises(NotFound) as caught:
                call()
            texts.add(str(caught.exception))
        self.assertEqual(len(texts), 1)
        with self.assertRaises(PermissionDenied):
            get_zone(self.reader, self.zone.pk, AccessLevel.EDIT)

    def test_edit_is_reported_next_to_approve_in_any_order(self):
        for first, second in ((AccessLevel.EDIT, AccessLevel.APPROVE),
                              (AccessLevel.APPROVE, AccessLevel.EDIT)):
            user = User.objects.create(username=f"both-{first}")
            group = Group.objects.create(name=f"both-{first}")
            GroupMembership.objects.create(user=user, group=group)
            ZoneAssignment.objects.create(zone=self.other, user=user, level=first)
            ZoneAssignment.objects.create(zone=self.other, group=group, level=second)
            self.assertEqual(effective_level(user, self.other), AccessLevel.EDIT)

    def test_requests_stay_listed_after_approval_is_switched_off(self):
        ChangeRequest.objects.create(zone=self.zone, summary="x", operations=[],
                                     requested_by=self.editor)
        self.assertEqual(list(pending_review_zones(self.admin)), [self.zone])

    def test_soa_and_ns_need_manage(self):
        self.assertFalse(can_edit_record_type(self.editor, self.zone, "SOA"))
        self.assertFalse(can_edit_record_type(self.editor, self.zone, "NS"))
        self.assertTrue(can_edit_record_type(self.editor, self.zone, "A"))
        self.assertTrue(can_edit_record_type(self.admin, self.zone, "SOA"))

    def test_lua_needs_both_the_zone_opt_in_and_an_administrator(self):
        self.assertFalse(can_edit_record_type(self.admin, self.zone, "LUA"))
        self.zone.lua_records_enabled = True
        self.zone.save()
        self.assertTrue(can_edit_record_type(self.admin, self.zone, "LUA"))
        self.assertFalse(can_edit_record_type(self.editor, self.zone, "LUA"))

    def test_inactive_user_has_no_access(self):
        self.editor.is_active = False
        self.editor.save()
        self.assertIsNone(effective_level(self.editor, self.zone))


class ZoneModelTests(TestCase):
    def test_reverse_zones_are_detected(self):
        self.assertTrue(Zone.objects.create(name="2.0.192.in-addr.arpa.").is_reverse)
        self.assertTrue(Zone.objects.create(name="8.b.d.0.1.0.0.2.ip6.arpa.").is_reverse)
        self.assertFalse(Zone.objects.create(name="example.net.").is_reverse)

    def test_names_are_canonicalised(self):
        zone = Zone.objects.create(name="Example.ORG")
        self.assertEqual(zone.name, "example.org.")
        self.assertEqual(zone.display_name, "example.org")
