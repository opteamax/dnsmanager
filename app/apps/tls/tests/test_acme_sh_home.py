"""What reaches acme.sh, and whose files it finds there."""

import tempfile
from pathlib import Path
from unittest import mock

from django.test import override_settings

from apps.core.exceptions import ValidationFailed
from apps.tls import acme_sh, service, storage
from apps.tls.forms import CertificateForm
from apps.tls.models import Certificate
from apps.tls.tasks import check_expiry
from apps.tls.tests.test_service import TlsTestCase

# The parts that matter, in the notation of the real script.
SCRIPT = """
  if [ -f "$ACCOUNT_CONF_PATH" ]; then
    . "$ACCOUNT_CONF_PATH"
  fi
  eval "$Le_ReloadCmd"
  NOTIFY_HOOK="x"
  [ "${HTTPS_INSECURE}" ] && insecure=1
"""
PLUGIN = """
  CF_Token="${CF_Token:-$(_readaccountconf_mutable CF_Token)}"
  CF_Key="${CF_Key:-x}"
  _saveaccountconf_mutable CF_Session "$session"
  echo "$NOTIFY_HOOK $USER"
"""


class AcmeShHomeCase(TlsTestCase):
    def setUp(self):
        super().setUp()
        installed = tempfile.TemporaryDirectory()
        self.addCleanup(installed.cleanup)
        root = Path(installed.name)
        (root / "acme.sh").write_text(SCRIPT)
        (root / "dnsapi").mkdir()
        (root / "dnsapi" / "dns_cf.sh").write_text(PLUGIN)
        patcher = override_settings(
            TLS={"directory": str(self.root), "acme_sh_path": str(root / "acme.sh")})
        patcher.enable()
        self.addCleanup(patcher.disable)

    def certificate(self, name, env=None, plugin="dns_cf"):
        certificate = Certificate(name=name, primary_domain=f"{name}.example.com",
                                  mode=Certificate.Mode.ACME_SH, acme_sh_dns_plugin=plugin)
        certificate.set_acme_sh_env(env or {})
        certificate.save()
        return certificate

    def environment(self, certificate):
        with mock.patch("subprocess.run", return_value=mock.Mock(
                returncode=0, stdout="", stderr="")) as run:
            acme_sh._run(certificate, ["--version"])
        return run.call_args.kwargs["env"], run.call_args.args[0]


class CredentialTests(AcmeShHomeCase):
    def test_only_what_the_plugin_reads_and_acme_sh_does_not(self):
        names = ["CF_Token", "CF_Key", "https_proxy", "ACCOUNT_CONF_PATH", "Le_ReloadCmd",
                 "NOTIFY_HOOK", "HTTPS_INSECURE", "insecure", "USER", "OPENSSL_CONF", "CF_Tokn"]
        self.assertEqual(
            acme_sh.refused_credentials("dns_cf", names),
            sorted(set(names) - {"CF_Token", "CF_Key", "https_proxy"}))

    def test_stored_values_from_before_the_check_are_dropped(self):
        certificate = self.certificate("web")
        env = {"CF_Token": "t", "NOTIFY_HOOK": "/x", "CF_Key": "a\nb"}
        with mock.patch.object(Certificate, "acme_sh_env", env):
            passed, _command = self.environment(certificate)
        self.assertEqual(set(passed), {"PATH", "LC_ALL", "CF_Token"})

    def test_a_value_cannot_start_a_line_of_its_own(self):
        for value in ("a\nb", "a\rb", "a\0b"):
            with self.subTest(value=value), self.assertRaises(ValidationFailed):
                Certificate().set_acme_sh_env({"CF_Token": value})

    def form(self, **values):
        return CertificateForm({
            "name": "web", "domains": "dns.example.com", "mode": "acme_sh",
            "key_type": "ecdsa-p256", "challenge": "http-01", "acme_sh_ca": "letsencrypt",
            "renew_before_days": "30", "acme_sh_dns_plugin": "dns_cf", **values})

    def test_the_form_names_what_is_refused(self):
        self.assertTrue(self.form(acme_sh_env="CF_Token=t").is_valid())
        self.assertIn("NOTIFY_HOOK", str(self.form(acme_sh_env="NOTIFY_HOOK=/x").errors))
        self.assertIn("ACCOUNT_CONF_PATH",
                      str(self.form(acme_sh_env="ACCOUNT_CONF_PATH=/x").errors))

    def test_plugins_that_run_local_commands_are_refused(self):
        self.assertIn("acme_sh_dns_plugin", self.form(acme_sh_dns_plugin="dns_nsd").errors)
        with self.assertRaises(ValidationFailed):
            acme_sh.issue(self.certificate("old", plugin="dns_nsd"))


class SeparateHomeTests(AcmeShHomeCase):
    def test_every_certificate_has_its_own(self):
        homes = []
        for name in ("a", "b"):
            _env, command = self.environment(self.certificate(name))
            homes.append({command[command.index(option) + 1]
                          for option in ("--home", "--config-home", "--cert-home")})
        self.assertFalse(homes[0] & homes[1])
        self.assertEqual(oct(storage.acme_sh_dir("a").stat().st_mode)[-3:], "700")

    def test_deleting_the_certificate_deletes_its_key_there_too(self):
        certificate = self.certificate("a")
        home = acme_sh._home(certificate)
        storage.write_private(home / "certs" / "a.example.com" / "a.example.com.key", "key")
        service.delete_certificate(self.admin, certificate)
        self.assertFalse(home.exists())

    def test_the_home_of_an_earlier_version_is_split_up(self):
        shared = storage.acme_sh_home(create=True)
        write = storage.write_private
        write(shared / "config/account.conf",
              "LOG_FILE='/x'\nSAVED_CF_Token='of-a'\nSAVED_CF_Session='kept'\n")
        write(shared / "config/ca/ca.example/directory/account.key", "account")
        write(shared / "config/acmedns/a.example.com.conf", "acme-dns")
        write(shared / "certs/a.example.com_ecc/a.example.com.conf", "a")
        write(shared / "certs/gone.example.com/gone.example.com.key", "key")
        first = self.certificate("a", {"CF_Token": "of-a"})
        second = self.certificate("b", {"CF_Key": "of-b"})

        check_expiry()

        for certificate in (first, second):
            home = storage.acme_sh_dir(certificate.name)
            self.assertEqual((home / "config/ca/ca.example/directory/account.key").read_text(),
                             "account")
            self.assertEqual((home / "config/account.conf").read_text(),
                             "SAVED_CF_Session='kept'\n")
            self.assertEqual(oct(home.stat().st_mode)[-3:], "700")
        self.assertTrue((storage.acme_sh_dir("a")
                         / "certs/a.example.com_ecc/a.example.com.conf").exists())
        self.assertFalse((storage.acme_sh_dir("b") / "certs/a.example.com_ecc").exists())
        self.assertFalse((shared / "config").exists())
        self.assertFalse((shared / "certs").exists())
