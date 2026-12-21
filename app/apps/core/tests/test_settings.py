"""How values get from the environment into the settings."""

import os
from unittest import mock

from django.test import SimpleTestCase

from config.settings.base import _Env


class EnvironmentTests(SimpleTestCase):
    def test_a_dollar_sign_is_just_a_character(self):
        for value in ("$ecret", "a$b", r"a\$b", "$$", "$HOME", "plain"):
            with self.subTest(value), mock.patch.dict(os.environ, {"SOME_PASSWORD": value}):
                self.assertEqual(_Env(SOME_PASSWORD=(str, ""))("SOME_PASSWORD"), value)

    def test_defaults_and_types(self):
        with mock.patch.dict(os.environ, {"SOME_LIST": "a,b"}):
            env = _Env(SOME_LIST=(list, []), SOME_MISSING=(int, 3))
            self.assertEqual((env("SOME_LIST"), env("SOME_MISSING")), (["a", "b"], 3))
            self.assertEqual(env("SOME_OTHER", default="x"), "x")
            self.assertEqual(env.db_url_config("postgres://u:p$w@h/d")["PASSWORD"], "p$w")
