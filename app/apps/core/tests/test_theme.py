"""Theme loading.

A theme file is a starting point that deployment automation applies; the
appearance editor is where a theme is actually maintained. Re-applying the
file on every deploy silently undid every change made there — reported as
"the font keeps resetting itself".
"""

import json
import tempfile
from io import StringIO
from pathlib import Path

from django.core.management import call_command
from django.test import TestCase

from apps.core.models import Branding


class LoadThemeTests(TestCase):
    def setUp(self):
        self.theme = {
            "name": "Example Corp",
            "product_name": "EXAMPLE",
            "font_family": '"Helvetica Neue", Helvetica, Arial, sans-serif',
            "color_accent": "#0b6e4f",
        }
        self.path = Path(tempfile.mkdtemp()) / "theme.json"
        self.path.write_text(json.dumps(self.theme))

    def _load(self, *args):
        out = StringIO()
        call_command("load_theme", str(self.path), *args, stdout=out)
        return out.getvalue()

    def test_a_theme_is_created_from_the_file(self):
        self._load("--activate")

        theme = Branding.objects.get(name="Example Corp")
        self.assertTrue(theme.is_active)
        self.assertEqual(theme.color_accent, "#0b6e4f")

    def test_create_only_leaves_an_edited_theme_alone(self):
        self._load("--activate")
        Branding.objects.filter(name="Example Corp").update(font_family="Inter, sans-serif")

        output = self._load("--activate", "--create-only")

        self.assertEqual(Branding.objects.get(name="Example Corp").font_family,
                         "Inter, sans-serif")
        self.assertIn("left as it is", output)

    def test_create_only_still_activates_a_theme_that_is_not_active(self):
        self._load()
        Branding.objects.filter(name="Example Corp").update(is_active=False,
                                                       font_family="Inter, sans-serif")

        self._load("--activate", "--create-only")

        theme = Branding.objects.get(name="Example Corp")
        self.assertTrue(theme.is_active)
        self.assertEqual(theme.font_family, "Inter, sans-serif")

    def test_without_create_only_the_file_wins(self):
        self._load()
        Branding.objects.filter(name="Example Corp").update(font_family="Inter, sans-serif")

        self._load()

        self.assertEqual(Branding.objects.get(name="Example Corp").font_family,
                         self.theme["font_family"])


class BrandingDefaultsTests(TestCase):
    def test_the_default_font_stack_does_not_name_helvetica(self):
        # fontconfig substitutes a missing Helvetica, and on a common Linux
        # desktop the substitute is a serif face — so naming it produces the
        # opposite of what the stack says.
        self.assertNotIn("Helvetica", Branding().font_family)
        self.assertTrue(Branding().font_family.rstrip().endswith("sans-serif"))


class ThemeStylesheetTests(TestCase):
    """The theme is rendered into a <style> element, not into HTML text.

    Django's escaping is right everywhere else and wrong here: inside <style>
    the browser does not decode entities, so an escaped quote reaches the
    stylesheet as the literal `&quot;` and every font family with a space in
    its name is dropped as unparseable. Reported as "the font is a serif" —
    the quoted families never applied at all.
    """

    # The sign-in page is enough: it extends the same base template, and an
    # anonymous request keeps the test to the theme rendering alone.

    def test_a_quoted_font_family_reaches_the_browser_unescaped(self):
        Branding.objects.create(
            name="Quoted", is_active=True,
            font_family='system-ui, "Segoe UI", "Noto Sans", sans-serif',
        )
        response = self.client.get("/login/")

        self.assertContains(response, '"Segoe UI"')
        self.assertNotContains(response, "&quot;Segoe UI&quot;")

    def test_custom_css_is_not_escaped_either(self):
        Branding.objects.create(
            name="Custom", is_active=True,
            custom_css='.wordmark::after { content: "·"; }',
        )
        response = self.client.get("/login/")

        self.assertContains(response, 'content: "·";')

    def test_a_closing_style_tag_cannot_escape_the_element(self):
        # The only way out of a <style> element, so it is the only thing that
        # has to be neutralised.
        Branding.objects.create(
            name="Hostile", is_active=True,
            custom_css="</style><script>alert(1)</script>",
        )
        response = self.client.get("/login/")

        self.assertNotContains(response, "<script>alert(1)</script>")
        self.assertNotContains(response, "</style><script>")
