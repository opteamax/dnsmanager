"""Values that end up in nginx configuration or acme.sh's environment."""

from django.test import TestCase

from apps.core.exceptions import ValidationFailed
from apps.tls.models import Certificate, validate_domain, validate_env_name


class DomainTests(TestCase):
    def test_host_names_and_wildcards_pass(self):
        for value in ("example.com", "*.example.com", "dnsmanager.test.example.com.",
                      "xn--bcher-kva.example"):
            with self.subTest(value=value):
                validate_domain(value)

    def test_configuration_syntax_does_not(self):
        for value in ("x.example.com; } server { listen 80;", "a.example.com\nb",
                      "example", "exa mple.com", "*.*.example.com"):
            with self.subTest(value=value), self.assertRaises(ValidationFailed):
                validate_domain(value)

    def test_saving_a_certificate_checks_its_names(self):
        certificate = Certificate(name="web", primary_domain="ok.example.com",
                                  additional_domains=["bad.example.com; include /etc/x;"])
        with self.assertRaises(ValidationFailed):
            certificate.save()

    def test_certificate_names_are_lower_case(self):
        with self.assertRaises(ValidationFailed):
            Certificate(name="Web", primary_domain="ok.example.com").save()


class EnvNameTests(TestCase):
    def test_provider_credentials_pass(self):
        for name in ("CF_Token", "HETZNER_Token", "AWS_ACCESS_KEY_ID"):
            validate_env_name(name)

    def test_process_control_variables_do_not(self):
        for name in ("LD_PRELOAD", "PATH", "BASH_ENV", "LE_WORKING_DIR", "HOME", "1X", "A B"):
            with self.subTest(name=name), self.assertRaises(ValidationFailed):
                validate_env_name(name)

    def test_the_api_path_checks_the_plugin_name(self):
        certificate = Certificate(name="dns", primary_domain="ok.example.com",
                                  acme_sh_dns_plugin="../../../app/mediafiles/x")
        with self.assertRaises(ValidationFailed):
            certificate.save()
