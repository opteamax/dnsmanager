"""An entry must not be lost over what the change contained."""

import datetime as dt

from django.test import TestCase

from apps.core import audit
from apps.core.models import AuditEntry


class ContentTests(TestCase):
    def _record(self, **kwargs):
        kwargs.setdefault("summary", "x")
        entry = audit.record("update", "record", **kwargs)
        return AuditEntry.objects.get(pk=entry.pk)

    def test_characters_the_database_does_not_take(self):
        entry = self._record(summary="a\x00b", detail="c\x00\ud800", object_id="d\x00",
                             zone="e\x00", before={"k\x00": ["v\x00", {"n": "\x00"}]},
                             after=("\udfff",))
        self.assertEqual((entry.summary, entry.detail, entry.object_id, entry.zone),
                         ("ab", "c?", "d", "e"))
        self.assertEqual(entry.before, {"k": ["v", {"n": ""}]})
        self.assertEqual(entry.after, ["?"])

    def test_values_longer_than_the_columns(self):
        entry = self._record(summary="s" * 600, object_id="o" * 300, zone="z" * 300,
                             actor="a" * 300)
        self.assertEqual([len(v) for v in (entry.summary, entry.object_id, entry.zone,
                                           entry.actor_label)], [500, 255, 255, 255])

    def test_values_json_does_not_know(self):
        entry = self._record(after={"at": dt.date(2030, 1, 2), 5: float("nan"), "n": 1.5,
                                    "none": None, "yes": True})
        self.assertEqual(entry.after, {"at": "2030-01-02", "5": "nan", "n": 1.5, "none": None,
                                       "yes": True})

    def test_an_address_that_is_none(self):
        self.assertIsNone(self._record(client_ip="unknown").client_ip)
        self.assertEqual(self._record(client_ip="fe80::1%eth0").client_ip, "fe80::1")
