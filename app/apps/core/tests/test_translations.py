"""The German catalogue: complete, and with the placeholders of the original."""

import ast
import re

from django.conf import settings
from django.test import SimpleTestCase, TestCase
from django.urls import reverse
from django.utils import translation

from apps.accounts.models import User

CATALOGUE = settings.BASE_DIR / "locale" / "de" / "LC_MESSAGES" / "django.po"


def entries():
    """The catalogue's entries as dictionaries, the header left out."""
    for block in CATALOGUE.read_text().split("\n\n")[1:]:
        entry, key = {"fuzzy": False}, None
        for line in block.splitlines():
            if line.startswith("#"):
                entry["fuzzy"] |= line.startswith("#,") and "fuzzy" in line
                continue
            if match := re.match(r"(msg\w+(?:\[\d\])?) ", line):
                key, line = match[1], line[match.end():]
                entry[key] = ""
            entry[key] += ast.literal_eval(line)
        if "msgid" in entry:
            yield entry


class CatalogueTests(SimpleTestCase):
    def test_every_text_is_translated_with_its_placeholders(self):
        checked = 0
        for entry in entries():
            originals = {entry["msgid"], entry.get("msgid_plural", entry["msgid"])}
            allowed = [sorted(re.findall(r"%\(\w+\)[sd]", text)) for text in originals]
            for key, text in entry.items():
                if not key.startswith("msgstr"):
                    continue
                with self.subTest(entry["msgid"][:60]):
                    self.assertTrue(text)
                    self.assertFalse(entry["fuzzy"])
                    self.assertIn(sorted(re.findall(r"%\(\w+\)[sd]", text)), allowed)
                checked += 1
        self.assertGreater(checked, 1000)


class LanguageChoiceTests(TestCase):
    """Which language applies, whether or not the catalogue has been compiled."""

    def setUp(self):
        self.addCleanup(translation.activate, translation.get_language())
        self.user = User.objects.create(username="carol")
        self.client.force_login(self.user)

    def language_of(self, **headers):
        return self.client.get(reverse("ui:profile"), headers=headers).headers["Content-Language"]

    def test_the_browser_decides_without_a_language_in_the_account(self):
        self.assertEqual(self.language_of(**{"accept-language": "de"}), "de")
        self.assertEqual(self.language_of(), "en")

    def test_the_language_in_the_account_wins(self):
        User.objects.update(language="de")
        self.assertEqual(self.language_of(**{"accept-language": "en"}), "de")

    def test_an_unknown_language_is_ignored(self):
        User.objects.update(language="xx")
        self.assertEqual(self.language_of(), "en")
