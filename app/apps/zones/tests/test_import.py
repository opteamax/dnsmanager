"""What an import may write, what it leaves behind, and how a batch proceeds."""

import io
import tarfile
import zipfile
from datetime import timedelta
from unittest import mock

from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from apps.accounts.models import User
from apps.core import crypto
from apps.core.exceptions import BackendError, Conflict, PermissionDenied, ValidationFailed
from apps.records import schedule, split_horizon
from apps.records import service as record_service
from apps.zones import importer, services
from apps.zones.archive import extract, guess_zone_name
from apps.zones.models import (
    AccessLevel,
    ChangeRequest,
    Nameserver,
    NameserverSet,
    Zone,
    ZoneAssignment,
    ZoneImport,
    ZoneImportBatch,
)
from apps.zones.tasks import apply_import_batch
from apps.zones.zonefile import parse_zonefile

from .fakes import FakePowerDNS, rrset, use_powerdns, use_secondaries

HEAD = """$TTL 3600
@ IN SOA ns1.example.com. hostmaster.example.com. 7 10800 3600 604800 3600
@ IN NS ns1.example.com.
"""


def _zip(files):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def _tar_gz(files):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


class ZoneFileTests(SimpleTestCase):
    def _records(self, content, zone="example.com"):
        return {(r["name"], r["type"]): r["records"] for r in parse_zonefile(content, zone)}

    def test_names_outside_the_zone_are_reported(self):
        for line in ("mail.other.net. A 192.0.2.1", "$ORIGIN other.net.\nmail A 192.0.2.1"):
            with self.subTest(line=line), self.assertRaises(ValidationFailed) as caught:
                parse_zonefile(HEAD + line, "example.com")
            self.assertIn("mail.other.net", str(caught.exception))

    def test_a_file_without_records_is_refused(self):
        with self.assertRaises(ValidationFailed):
            parse_zonefile("; nothing here\n", "example.com")

    def test_powerdns_own_types_are_read(self):
        lua = "A \"ifportup(443, {'192.0.2.10'}) ; not a comment\""
        records = self._records(HEAD + f"@ ALIAS cdn.example.net.\nlb 60 IN LUA {lua}\n")
        self.assertEqual(records["example.com.", "ALIAS"], ["cdn.example.net."])
        self.assertEqual(records["lb.example.com.", "LUA"], [lua])

    def test_lua_cannot_hide_behind_its_number(self):
        for line in ("x TYPE65402 \\# 3 000000", 'x TYPE65402 A "os.exit()"'):
            with self.subTest(line=line):
                try:
                    records = self._records(HEAD + line)
                except ValidationFailed:
                    continue
                self.assertIn(("x.example.com.", "LUA"), records)

    def test_records_are_spelled_the_way_powerdns_accepts_them(self):
        for rtype, written, expected in (
            ("HTTPS", '1 . alpn="h2,h3" port="853"', "1 . alpn=h2,h3 port=853"),
            ("CERT", "PKIX 0 0 MIIB", "1 0 0 MIIB"),
            ("LOC", "42 21 54 N 71 6 18 W -24m",
             "42 21 54.000 N 71 6 18.000 W -24.00m 1.00m 10000.00m 10.00m"),
            ("OPENPGPKEY", "A" * 80, "A" * 80),
            ("TXT", '"é"', '"é"'),
        ):
            with self.subTest(rtype=rtype):
                records = self._records(HEAD + f"x {rtype} {written}\n")
                self.assertEqual(records["x.example.com.", rtype], [expected])

    def test_generated_records_are_limited(self):
        with mock.patch("apps.zones.zonefile.MAX_RECORDS", 1000):
            for line in ("$GENERATE 1-999999999 h$ A 192.0.2.1",
                         "$GENERATE (\n1-999999999 h$ A 192.0.2.1 )"):
                with self.subTest(line=line), self.assertRaises(ValidationFailed) as caught:
                    parse_zonefile(HEAD + line, "example.com")
                self.assertIn("1000", str(caught.exception))
        self.assertEqual(len(parse_zonefile(HEAD + "$GENERATE 1-50 h$ A 192.0.2.1", "example.com")),
                         52)


class ArchiveTests(SimpleTestCase):
    def test_a_zone_with_an_unusual_name_is_read_and_the_rest_is_listed(self):
        soa = HEAD.replace("ns1.example.com. hostmaster.example.com. 7",
                           "ns1.example.com. hostmaster.example.com. (\n ; serial\n 7").replace(
            "604800 3600", "604800 3600 )")
        files, skipped = extract("zones.zip", _zip({
            "example.md": HEAD, "readme.io": soa, "README.md": "The SOA record is kept.",
            ".DS_Store": "junk", "old.zip": "PK",
        }))
        self.assertEqual([f.filename for f in files], ["example.md", "readme.io"])
        self.assertEqual(sorted(s["file"] for s in skipped), [".DS_Store", "README.md", "old.zip"])

    def test_binary_files_are_skipped_and_listed(self):
        for pack in (lambda files: ("z.zip", _zip(files)), lambda files: ("z.tgz", _tar_gz(files))):
            files, skipped = extract(*pack({"example.com": HEAD.encode(),
                                            "example.com.jnl": b";BIND LOG V9\n\0\0"}))
            self.assertEqual([f.filename for f in files], ["example.com"])
            self.assertEqual([s["file"] for s in skipped], ["example.com.jnl"])

    def test_unreadable_archives_are_reported(self):
        plain = _zip({"example.com": HEAD * 50})
        encrypted = bytearray(plain)
        # Bit 0 of the flags, in the local header and in the directory.
        encrypted[6] |= 1
        encrypted[encrypted.rindex(b"PK\x01\x02") + 8] |= 1
        damaged = bytearray(plain)
        damaged[60] ^= 0xFF
        whole = _tar_gz({"example.com": bytes(range(1, 250)) * 2000})
        for label, name, data in (
            ("encrypted", "z.zip", bytes(encrypted)), ("checksum", "z.zip", bytes(damaged)),
            ("cut short", "z.tar.gz", whole[: len(whole) // 2]), ("no tar", "z.tar.xz", b"x"),
            ("broken gzip", "z.tgz", whole[:200] + b"\xff" * 400 + whole[600:]),
        ):
            with self.subTest(label), self.assertRaises(ValidationFailed):
                extract(name, data)

    def test_the_zone_is_the_owner_of_the_soa(self):
        for content, expected in (
            ("$ORIGIN .\nexample.com 3600 IN SOA a. b. 1 1 1 1 1", "example.com"),
            ("$ORIGIN com.\nexample IN SOA a. b. 1 1 1 1 1\n$ORIGIN example.com.", "example.com"),
            ("$ORIGIN example.com.\n; SOA first\n@ 1D IN SOA a. b. 1 1 1 1 1", "example.com"),
        ):
            with self.subTest(content=content):
                self.assertEqual(guess_zone_name("unknown", content), expected)


class Base(TestCase):
    def setUp(self):
        self.pdns = use_powerdns(self)
        self.admin = User.objects.create(username="admin", is_dns_admin=True)
        self.editor = User.objects.create(username="editor")

    def hosted(self, name="example.com.", *rrsets, **fields):
        self.pdns.add_zone(name, *rrsets)
        zone = Zone.objects.create(name=name, **fields)
        ZoneAssignment.objects.create(zone=zone, user=self.editor, level=AccessLevel.MANAGE)
        return zone

    def stage(self, body, user=None, name="example.com", replace=True):
        return importer.stage_import(user or self.admin, zone_name=name, content=HEAD + body,
                                     replace_existing=replace)


class ApplyTests(Base):
    def test_a_new_zone_gets_the_content_and_the_soa_of_the_file(self):
        """With a serial above the one PowerDNS began to count with."""
        record = importer.apply_import(self.admin, self.stage("www A 192.0.2.1"))
        self.assertEqual(record.state, ZoneImport.State.APPLIED)
        self.assertEqual(self.pdns.contents("example.com.", "www.example.com.", "A"), ["192.0.2.1"])
        self.assertEqual(self.pdns.contents("example.com.", "example.com.", "SOA"), [
            "ns1.example.com. hostmaster.example.com. 2026010102 10800 3600 604800 3600"])

    def test_a_zone_changed_after_the_review_is_not_written_to(self):
        zone = self.hosted("example.com.", rrset("www.example.com.", "A", "192.0.2.1"))
        record = self.stage("www A 192.0.2.2", replace=False)
        record_service.add_record(self.admin, zone, name="www", rtype="A", content="192.0.2.99")
        with self.assertRaises(Conflict):
            importer.apply_import(self.admin, record)
        self.assertEqual(self.pdns.contents("example.com.", "www.example.com.", "A"),
                         ["192.0.2.1", "192.0.2.99"])

    def test_a_ttl_lowered_ahead_of_an_expiry_is_not_a_difference(self):
        zone = self.hosted("example.com.", rrset("www.example.com.", "A", "192.0.2.1", ttl=3600))
        records = self.pdns.zones["example.com."]
        before = self.stage("www 3600 A 192.0.2.1", replace=False).diff["unchanged_count"]
        record = record_service.list_records(zone, rtype="A")[0]
        schedule.set_expiry(self.admin, zone, record["id"], {"valid_for": "10"})
        self.assertNotIn(3600, [r["ttl"] for r in records["rrsets"] if r["type"] == "A"])
        after = self.stage("www 3600 A 192.0.2.1", replace=False).diff
        self.assertEqual(after["unchanged_count"], before)

    def test_an_import_interrupted_after_its_write_ends_as_applied(self):
        zone = self.hosted("example.com.", rrset("old.example.com.", "A", "192.0.2.9"))
        for approval in (False, True):
            with self.subTest(approval=approval):
                record = self.stage(f"www A 192.0.2.{1 + approval}")
                with mock.patch.object(ZoneImport, "save", side_effect=SystemExit), \
                        self.assertRaises(SystemExit):
                    importer.apply_import(self.admin, record)
                ZoneImport.objects.update(claimed_at=timezone.now() - timedelta(days=1))
                Zone.objects.filter(pk=zone.pk).update(approval_required=approval)
                record = importer.apply_import(self.admin, ZoneImport.objects.get(pk=record.pk))
                self.assertEqual(record.state, ZoneImport.State.APPLIED)
        self.assertFalse(ChangeRequest.objects.exists())

    def test_only_what_was_shown_is_written(self):
        """A disabled record is shown as one, and what is equal is not written."""
        off = rrset("off.example.com.", "A", "192.0.2.1", ttl=3600)
        off["records"][0]["disabled"] = True
        self.hosted("example.com.", off, rrset("same.example.com.", "A", "192.0.2.3"))
        record = self.stage("off A 192.0.2.1\nsame A 192.0.2.3")
        changed = [r for r in record.diff["changed"] if r["type"] == "A"]
        self.assertEqual([(r["name"], r["previous"]["disabled"]) for r in changed],
                         [("off.example.com.", ["192.0.2.1"])])
        importer.apply_import(self.admin, record)
        self.assertEqual({op["name"] for _zone, ops in self.pdns.patches for op in ops},
                         {"off.example.com."})

    def test_a_failed_import_leaves_the_zone_on_a_secondary_alone(self):
        """In a migration that is the copy which answers the public."""
        secondaries = use_secondaries(self)
        nameserver_set = NameserverSet.objects.create(
            name="d", is_default=True, master_addresses=["203.0.113.1"])
        nameserver_set.servers.create(hostname="ns1.example.net", api_url="https://ns1:8081",
                                      provisioning=Nameserver.Provisioning.API)
        nameserver_set.servers.update(api_key_encrypted=crypto.encrypt("k"))
        secondary = secondaries.setdefault("https://ns1:8081", FakePowerDNS())
        secondary.add_zone("example.com.", kind="Slave", masters=["198.51.100.1"])
        record = self.stage("www A 192.0.2.1")
        self.pdns.fail = {"patch_rrsets": ValidationFailed("bad record")}
        with self.assertRaises(ValidationFailed):
            importer.apply_import(self.admin, record)
        self.assertEqual(self.pdns.zones, {})
        self.assertIn("example.com.", secondary.zones)

    def test_the_exception_for_acme_clients_is_not_for_imports(self):
        self.hosted(approval_required=True, acme_without_approval=True)
        record = importer.apply_import(
            self.admin, self.stage("_acme-challenge TXT token", replace=False))
        self.assertEqual(record.state, ZoneImport.State.QUEUED)
        self.assertEqual(self.pdns.patches, [])
        self.assertTrue(Zone.objects.get().acme_without_approval)

    def test_a_zone_created_after_the_review_is_not_written_to(self):
        record = self.stage("www A 192.0.2.1")
        self.hosted(approval_required=True)
        with self.assertRaises(ValidationFailed):
            importer.apply_import(self.admin, record)
        self.assertEqual(self.pdns.patches, [])
        self.assertFalse(ChangeRequest.objects.exists())

    def test_a_zone_only_powerdns_knows_is_not_written_to(self):
        record = self.stage("www A 192.0.2.1")
        self.pdns.add_zone("example.com.")
        with self.assertRaises(Exception) as caught:
            importer.apply_import(self.admin, record)
        self.assertIn("already exists", str(caught.exception))
        self.assertEqual(self.pdns.patches, [])
        self.assertFalse(Zone.objects.exists())

    def test_a_zone_deleted_after_the_review_is_not_created_again(self):
        self.hosted()
        record = self.stage("www A 192.0.2.1")
        services.delete_zone(self.admin, Zone.objects.get())
        with self.assertRaises(ValidationFailed):
            importer.apply_import(self.admin, record)
        self.assertEqual(self.pdns.zones, {})

    def test_a_refused_import_creates_no_zone(self):
        record = self.stage('x LUA A "os.exit()"')
        with self.assertRaises(ValidationFailed):
            importer.apply_import(self.admin, record)
        self.assertEqual((self.pdns.zones, Zone.objects.count()), ({}, 0))
        record.refresh_from_db()
        self.assertEqual(record.state, ZoneImport.State.PARSED)

    def test_a_new_zone_whose_content_is_rejected_is_removed_again(self):
        record = self.stage("www A 192.0.2.1")
        with mock.patch("apps.records.service.apply_operations",
                        side_effect=ValidationFailed("Not in expected format")), \
                self.assertRaises(ValidationFailed):
            importer.apply_import(self.admin, record)
        self.assertEqual((self.pdns.zones, Zone.objects.count()), ({}, 0))
        record.refresh_from_db()
        self.assertEqual(record.state, ZoneImport.State.FAILED)
        self.assertIn("expected format", record.error)

    def test_a_name_can_change_between_cname_and_another_type(self):
        self.hosted("example.com.", rrset("www.example.com.", "A", "192.0.2.1"))
        importer.apply_import(self.admin, self.stage("www CNAME x.example.net."))
        self.assertEqual(self.pdns.contents("example.com.", "www.example.com.", "CNAME"),
                         ["x.example.net."])
        importer.apply_import(self.admin, self.stage("www A 192.0.2.2"))
        self.assertEqual(self.pdns.contents("example.com.", "www.example.com.", "A"),
                         ["192.0.2.2"])

    def test_lua_needs_an_administrator_and_a_zone_that_allows_it(self):
        lua = "A \"ifportup(443, {'192.0.2.10'})\""
        zone = self.hosted()
        with self.assertRaises(ValidationFailed):
            importer.apply_import(self.admin, self.stage(f"x LUA {lua}"))
        Zone.objects.filter(pk=zone.pk).update(lua_records_enabled=True)
        with self.assertRaises(PermissionDenied):
            importer.apply_import(self.editor, self.stage(f"x LUA {lua}", self.editor))
        self.assertEqual(self.pdns.patches, [])
        importer.apply_import(self.admin, self.stage(f"x LUA {lua}"))
        self.assertEqual(self.pdns.contents("example.com.", "x.example.com.", "LUA"), [lua])

    def test_a_hosted_child_zone_is_named_only_to_those_who_may_see_it(self):
        self.hosted()
        self.pdns.add_zone("sub.example.com.")
        Zone.objects.create(name="sub.example.com.")
        texts = []
        for user in (self.admin, self.editor):
            record = self.stage("www.sub A 192.0.2.1", user=user, replace=False)
            with self.assertRaises(ValidationFailed) as caught:
                importer.apply_import(user, record)
            texts.append(str(caught.exception).replace("www.sub.example.com", ""))
        self.assertIn("sub.example.com", texts[0])
        self.assertNotIn("sub.example.com", texts[1])

    def test_a_name_of_a_hosted_child_zone_is_refused_but_its_delegation_is_not(self):
        self.hosted()
        self.hosted("sub.example.com.")
        with self.assertRaises(ValidationFailed):
            importer.apply_import(self.admin, self.stage("www.sub A 192.0.2.1"))
        self.assertEqual(self.pdns.patches, [])
        record = importer.apply_import(
            self.admin, self.stage("sub NS ns1.sub\nns1.sub A 192.0.2.53"))
        self.assertEqual(record.state, ZoneImport.State.APPLIED)

    def test_a_plain_record_beside_a_split_one_is_refused(self):
        split = split_horizon.compose("A", [
            split_horizon.Rule(["10.0.0.0/8"], ["10.1.2.3"]),
            split_horizon.Rule(["0.0.0.0/0", "::/0"], ["203.0.113.10"]),
        ])
        self.hosted("example.com.", rrset("vpn.example.com.", "LUA", split),
                    lua_records_enabled=True)
        with self.assertRaises(ValidationFailed) as caught:
            importer.apply_import(self.admin, self.stage("vpn A 192.0.2.1", replace=False))
        self.assertIn("split horizon", str(caught.exception))
        self.assertEqual(self.pdns.patches, [])
        # Replacing the zone deletes the split record, which is what was reviewed.
        importer.apply_import(self.admin, self.stage("vpn A 192.0.2.1"))
        self.assertIsNone(self.pdns.contents("example.com.", "vpn.example.com.", "LUA"))

    def test_an_import_is_applied_once(self):
        self.hosted(approval_required=True)
        record = self.stage("www A 192.0.2.1")
        other = ZoneImport.objects.get(pk=record.pk)
        importer.apply_import(self.admin, record)
        with self.assertRaises(ValidationFailed):
            importer.apply_import(self.admin, other)
        self.assertEqual(ChangeRequest.objects.count(), 1)

    def test_content_the_database_cannot_store_is_refused(self):
        with self.assertRaises(ValidationFailed):
            self.stage("www TXT \0")

    def test_a_unicode_zone_name_is_the_registered_one(self):
        record = self.stage("www A 192.0.2.1", name="straße.example")
        self.assertEqual(record.zone_name, "xn--strae-oqa.example.")


class BatchTests(Base):
    def batch(self, files, **kwargs):
        return importer.stage_bulk_import(self.admin, filename="zones.zip", data=_zip(files),
                                          **kwargs)

    def test_two_files_for_one_zone_are_left_for_the_operator_to_choose(self):
        batch = self.batch({"internal/example.com": HEAD + "www A 10.0.0.1",
                            "external/example.com": HEAD + "www A 192.0.2.1",
                            "example.net": HEAD})
        twins = list(batch.imports.filter(zone_name="example.com."))
        self.assertEqual([(t.selected, t.state) for t in twins], [(False, "parsed")] * 2)
        self.assertIn("internal/example.com", twins[1].error)
        self.assertTrue(batch.imports.get(zone_name="example.net.").selected)

        # Selecting both applies one and reports the other.
        batch.imports.update(selected=True)
        importer.apply_bulk_import(self.admin, batch)
        self.assertEqual(sorted(batch.imports.filter(zone_name="example.com.")
                                .values_list("state", flat=True)), ["applied", "failed"])
        self.assertEqual(len(self.pdns.contents("example.com.", "www.example.com.", "A")), 1)

    def test_a_long_path_and_an_undecodable_name_are_stored(self):
        batch = self.batch({"d/" * 200 + "example.com": HEAD})
        self.assertEqual(batch.imports.count(), 1)
        batch = importer.stage_bulk_import(
            self.admin, filename="z.tgz", data=_tar_gz({"\udcff/example.net": HEAD.encode(),
                                                        "\udcff.txt": b"x"}))
        self.assertEqual(batch.imports.count(), 1)

    def test_nothing_is_stored_of_an_archive_that_is_not_read_to_the_end(self):
        real, calls = parse_zonefile, []

        def interrupted(*args, **kwargs):
            calls.append(1)
            if len(calls) == 3:
                raise SystemExit(1)
            return real(*args, **kwargs)

        with mock.patch("apps.zones.importer.parse_zonefile", interrupted), \
                self.assertRaises(SystemExit):
            self.batch({f"z{i}.example": HEAD for i in range(3)})
        self.hosted()
        self.pdns.fail = {"get_zone": BackendError("down")}
        with self.assertRaises(BackendError):
            self.batch({"example.com": HEAD})
        self.assertFalse(ZoneImportBatch.objects.exists())
        self.assertFalse(ZoneImport.objects.exists())

    def test_the_files_of_an_archive_share_one_limit(self):
        files = {f"z{i}.example": HEAD + "$GENERATE 1-60 h$ A 192.0.2.1" for i in range(3)}
        with mock.patch("apps.zones.zonefile.MAX_RECORDS", 100), \
                self.assertRaises(ValidationFailed):
            self.batch(files)
        with mock.patch("apps.zones.zonefile.MAX_LINES", 12), \
                self.assertRaises(ValidationFailed):
            self.batch({f"z{i}.example": HEAD + "\n" * 5 for i in range(3)})
        self.assertFalse(ZoneImportBatch.objects.exists())

    def _start(self, batch):
        with self.captureOnCommitCallbacks(execute=True):
            importer.start_bulk_import(self.admin, batch)
        batch.refresh_from_db()

    def test_a_batch_runs_in_the_background(self):
        batch = self.batch({f"z{i}.example": HEAD for i in range(3)})
        with self.captureOnCommitCallbacks() as callbacks:
            started = importer.start_bulk_import(self.admin, batch)
            self.assertEqual(started.state, ZoneImportBatch.State.APPLYING)
            self.assertEqual(started.progress()["done"], 0)
            self.assertFalse(started.can_apply)
            with self.assertRaises(ValidationFailed):
                importer.start_bulk_import(self.admin, batch)
        self.assertEqual(self.pdns.zones, {})
        callbacks[0]()
        batch.refresh_from_db()
        self.assertEqual(batch.state, ZoneImportBatch.State.APPLIED)
        self.assertEqual(batch.progress(), {"total": 3, "done": 3, "applied": 3, "queued": 0,
                                            "failed": 0, "current": ""})

    def test_one_failure_does_not_stop_the_others(self):
        batch = self.batch({"a.example": HEAD + 'x LUA A "1"', "b.example": HEAD})
        self._start(batch)
        self.assertEqual(batch.state, ZoneImportBatch.State.PARTIAL)
        self.assertEqual(list(self.pdns.zones), ["b.example."])

    def test_a_slice_ends_and_the_next_one_goes_on(self):
        batch = self.batch({f"z{i}.example": HEAD for i in range(3)})
        importer.start_bulk_import(self.admin, batch)
        with mock.patch("apps.zones.importer.time") as clock:
            clock.monotonic.side_effect = [0, 0, 99]
            self.assertEqual(importer.continue_bulk_import(batch.pk, self.admin, seconds=10), 0)
        self.assertEqual(batch.progress()["done"], 1)
        apply_import_batch(batch.pk, self.admin.pk)
        self.assertEqual(batch.progress()["done"], 3)

    def test_an_interrupted_zone_is_finished_after_a_restart(self):
        batch = self.batch({"a.example": HEAD + "www A 192.0.2.1"})
        importer.start_bulk_import(self.admin, batch)
        record = batch.imports.get()
        # The worker dies right after it has created the zone.
        record.claim()
        services.create_zone(self.admin, "a.example", for_import=record)

        # Delivered again at once: the claim may still belong to somebody.
        self.assertEqual(importer.continue_bulk_import(batch.pk, self.admin), 60)
        self.assertIsNone(self.pdns.contents("a.example.", "www.a.example.", "A"))

        long_ago = timezone.now() - timedelta(hours=1)
        ZoneImport.objects.update(claimed_at=long_ago)
        ZoneImportBatch.objects.update(last_activity_at=long_ago)
        batch.refresh_from_db()
        self.assertTrue(batch.is_stalled)
        self._start(batch)
        self.assertEqual(batch.state, ZoneImportBatch.State.APPLIED)
        self.assertEqual(self.pdns.contents("a.example.", "www.a.example.", "A"), ["192.0.2.1"])
        self.assertIn(" 2026010102 ", self.pdns.contents("a.example.", "a.example.", "SOA")[0])

    def test_delivering_the_task_again_changes_nothing(self):
        self.hosted("a.example.", approval_required=True)
        batch = self.batch({"a.example": HEAD + "www A 192.0.2.1"})
        self._start(batch)
        apply_import_batch(batch.pk, self.admin.pk)
        self.assertEqual(ChangeRequest.objects.count(), 1)
        self.assertEqual(batch.progress()["queued"], 1)

    def test_a_deactivated_account_applies_nothing(self):
        batch = self.batch({"a.example": HEAD})
        importer.start_bulk_import(self.admin, batch)
        User.objects.update(is_active=False)
        apply_import_batch(batch.pk, self.admin.pk)
        batch.refresh_from_db()
        self.assertEqual((batch.state, self.pdns.zones), (ZoneImportBatch.State.PARTIAL, {}))
        self.assertTrue(batch.error)

    def test_a_broker_that_is_down_leaves_the_batch_ready(self):
        batch = self.batch({"a.example": HEAD})
        with mock.patch("apps.zones.tasks.apply_import_batch.delay", side_effect=OSError("x")), \
                self.assertRaises(BackendError), self.captureOnCommitCallbacks(execute=True):
            importer.start_bulk_import(self.admin, batch)
        batch.refresh_from_db()
        self.assertEqual(batch.state, ZoneImportBatch.State.PARSED)

    def test_nothing_selected_is_said_and_does_not_use_the_batch_up(self):
        batch = self.batch({"a.example": HEAD})
        batch.imports.update(selected=False)
        with self.assertRaises(ValidationFailed):
            importer.start_bulk_import(self.admin, batch)
        batch.refresh_from_db()
        self.assertEqual(batch.state, ZoneImportBatch.State.PARSED)
