"""Bulk import: unpacking archives, and refusing the hostile ones."""

import io
import tarfile
import zipfile

from django.test import SimpleTestCase, TestCase

from apps.accounts.models import User
from apps.core.exceptions import ValidationFailed
from apps.zones.archive import extract, guess_zone_name, is_archive
from apps.zones.importer import stage_bulk_import
from apps.zones.models import ZoneImport, ZoneImportBatch

ZONE_FILE = """$ORIGIN example.com.
$TTL 3600
@   IN  SOA ns1.example.com. hostmaster.example.com. 2026010101 10800 3600 604800 3600
@   IN  NS  ns1.example.com.
@   IN  NS  ns2.example.com.
www IN  A   192.0.2.10
mail IN A   192.0.2.20
@   IN  MX  10 mail.example.com.
"""

SECOND_ZONE = ZONE_FILE.replace("example.com", "example.net")


def _zip(files: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def _tar(files: dict[str, str], mode: str = "w:gz") -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode=mode) as archive:
        for name, content in files.items():
            data = content.encode()
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


class DetectionTests(SimpleTestCase):
    def test_zip_is_detected_by_content_not_by_name(self):
        self.assertTrue(is_archive("zones.txt", _zip({"a.zone": ZONE_FILE})))

    def test_every_tar_compression_is_detected(self):
        for mode, name in (("w", "zones.tar"), ("w:gz", "zones.tar.gz"),
                           ("w:bz2", "zones.tar.bz2"), ("w:xz", "zones.tar.xz")):
            with self.subTest(mode=mode):
                self.assertTrue(is_archive(name, _tar({"a.zone": ZONE_FILE}, mode)))

    def test_a_plain_zone_file_is_not_an_archive(self):
        self.assertFalse(is_archive("example.com.zone", ZONE_FILE.encode()))


class ExtractionTests(SimpleTestCase):
    def test_zip_members_are_returned(self):
        files, skipped = extract("zones.zip", _zip({"example.com.zone": ZONE_FILE,
                                                    "example.net.zone": SECOND_ZONE}))
        self.assertEqual(len(files), 2)
        self.assertEqual(skipped, [])

    def test_tar_members_are_returned(self):
        files, _skipped = extract("zones.tar.xz",
                                  _tar({"zones/example.com": ZONE_FILE}, "w:xz"))
        self.assertEqual(len(files), 1)

    def test_documentation_files_are_ignored(self):
        files, _skipped = extract("zones.zip", _zip({"README.md": "hello",
                                                     "example.com.zone": ZONE_FILE}))
        self.assertEqual([f.filename for f in files], ["example.com.zone"])

    def test_path_traversal_is_refused(self):
        files, skipped = extract("evil.zip", _zip({"../../etc/passwd": "root:x:0:0"}))
        self.assertEqual(files, [])
        self.assertEqual(skipped[0]["reason"], "unsafe path")

    def test_absolute_paths_are_refused(self):
        files, skipped = extract("evil.tar", _tar({"/etc/shadow": "x"}, "w"))
        self.assertEqual(files, [])
        self.assertTrue(skipped)

    def test_tar_c_dot_prefixes_are_handled(self):
        # `tar czf x.tar.gz -C zones .` names every member "./example.com.zone".
        files, skipped = extract("zones.tar.gz", _tar({"./example.com.zone": ZONE_FILE}))
        self.assertEqual([f.filename for f in files], ["example.com.zone"])
        self.assertEqual(skipped, [])

    def test_hidden_files_are_still_ignored(self):
        files, _skipped = extract("zones.zip", _zip({".DS_Store": "junk",
                                                     "example.com.zone": ZONE_FILE}))
        self.assertEqual([f.filename for f in files], ["example.com.zone"])

    def test_a_corrupt_archive_is_reported(self):
        with self.assertRaises(ValidationFailed):
            extract("broken.zip", b"PK\x03\x04not-really-a-zip")


class ZoneNameTests(SimpleTestCase):
    def test_origin_wins(self):
        self.assertEqual(guess_zone_name("anything.txt", ZONE_FILE), "example.com")

    def test_soa_owner_is_used_without_an_origin(self):
        content = ZONE_FILE.replace("$ORIGIN example.com.\n", "").replace(
            "@   IN  SOA", "example.org. IN SOA"
        )
        self.assertEqual(guess_zone_name("unknown", content), "example.org")

    def test_filename_conventions_are_understood(self):
        for filename in ("example.com.zone", "db.example.com", "zones/example.com.db",
                         "example.com"):
            with self.subTest(filename=filename):
                self.assertEqual(guess_zone_name(filename, "; nothing useful"), "example.com")

    def test_a_file_that_names_no_zone_returns_none(self):
        self.assertIsNone(guess_zone_name("notes", "; nothing useful"))


class BulkImportTests(TestCase):
    def setUp(self):
        self.admin = User.objects.create(username="admin", is_dns_admin=True)
        self.editor = User.objects.create(username="editor")

    def test_an_archive_stages_one_import_per_zone(self):
        batch = stage_bulk_import(
            self.admin, filename="zones.tar.gz",
            data=_tar({"example.com.zone": ZONE_FILE, "example.net.zone": SECOND_ZONE}),
        )
        self.assertEqual(batch.state, ZoneImportBatch.State.PARSED)
        self.assertEqual(
            sorted(batch.imports.values_list("zone_name", flat=True)),
            ["example.com.", "example.net."],
        )
        for record in batch.imports.all():
            self.assertTrue(record.create_zone)
            self.assertEqual(record.state, ZoneImport.State.PARSED)
            self.assertTrue(record.diff["added"])

    def test_nothing_is_written_until_the_batch_is_applied(self):
        from apps.zones.models import Zone

        stage_bulk_import(self.admin, filename="zones.zip",
                          data=_zip({"example.com.zone": ZONE_FILE}))
        self.assertFalse(Zone.objects.exists())

    def test_a_broken_file_is_recorded_and_deselected_not_fatal(self):
        batch = stage_bulk_import(
            self.admin, filename="zones.zip",
            data=_zip({"example.com.zone": ZONE_FILE,
                       "example.net.zone": "$ORIGIN example.net.\nthis is not a zone file ("}),
        )
        states = dict(batch.imports.values_list("zone_name", "state"))
        self.assertEqual(states["example.com."], ZoneImport.State.PARSED)
        self.assertEqual(states["example.net."], ZoneImport.State.FAILED)
        self.assertFalse(batch.imports.get(zone_name="example.net.").selected)

    def test_a_non_admin_cannot_create_zones_through_a_batch(self):
        batch = stage_bulk_import(self.editor, filename="zones.zip",
                                  data=_zip({"example.com.zone": ZONE_FILE}))
        self.assertEqual(batch.imports.count(), 0)
        self.assertIn("may not create", batch.skipped[0]["reason"])

    def test_an_upload_with_no_zone_files_fails_loudly(self):
        with self.assertRaises(ValidationFailed):
            stage_bulk_import(self.admin, filename="docs.zip",
                              data=_zip({"README.md": "nothing here"}))
