"""Split horizon: rules in, LUA out, and the same rules back again."""

from django.test import SimpleTestCase

from apps.core.exceptions import ValidationFailed
from apps.records.split_horizon import Rule, compose, parse, validate_network


class ComposeTests(SimpleTestCase):
    def _rules(self):
        return [
            Rule(["10.0.0.0/8"], ["10.1.2.3"]),
            Rule(["0.0.0.0/0", "::/0"], ["203.0.113.10"]),
        ]

    def test_the_expression_matches_what_powerdns_expects(self):
        content = compose("A", self._rules())
        self.assertEqual(
            content,
            'A "view({{{\'10.0.0.0/8\'}, {\'10.1.2.3\'}}, '
            '{{\'0.0.0.0/0\', \'::/0\'}, {\'203.0.113.10\'}}})"',
        )

    def test_rules_survive_a_round_trip(self):
        query_type, rules = parse(compose("A", self._rules()))

        self.assertEqual(query_type, "A")
        self.assertEqual(rules, self._rules())

    def test_several_answers_in_one_rule(self):
        rules = [Rule(["192.168.0.0/16"], ["192.168.1.1", "192.168.1.2"]),
                 Rule(["0.0.0.0/0"], ["203.0.113.1"])]
        _type, parsed = parse(compose("A", rules))
        self.assertEqual(parsed[0].answers, ["192.168.1.1", "192.168.1.2"])

    def test_a_missing_default_rule_is_refused(self):
        with self.assertRaises(ValidationFailed) as caught:
            compose("A", [Rule(["10.0.0.0/8"], ["10.1.2.3"])])
        self.assertIn("default", str(caught.exception))

    def test_answers_are_validated_against_the_record_type(self):
        with self.assertRaises(ValidationFailed) as caught:
            compose("A", [Rule(["10.0.0.0/8"], ["not-an-address"]),
                          Rule(["0.0.0.0/0"], ["203.0.113.1"])])
        self.assertIn("IPv4", str(caught.exception))

    def test_an_unsupported_type_says_which_are_supported(self):
        with self.assertRaises(ValidationFailed) as caught:
            compose("MX", [Rule(["0.0.0.0/0"], ["mail.example.com."])])
        self.assertIn("A, AAAA, CNAME, TXT", str(caught.exception))

    def test_a_rule_without_networks_is_refused(self):
        with self.assertRaises(ValidationFailed):
            compose("A", [Rule([], ["10.1.2.3"]), Rule(["0.0.0.0/0"], ["203.0.113.1"])])

    def test_cname_answers_are_made_absolute(self):
        content = compose("CNAME", [Rule(["10.0.0.0/8"], ["internal.example.com"]),
                                    Rule(["0.0.0.0/0"], ["www.example.com"])])
        self.assertIn("'internal.example.com.'", content)

    def test_text_answers_carry_no_quotes_of_their_own(self):
        # Checked against a live PowerDNS 5.0.7: {'hello'} answers
        # TXT "hello", while {'\"hello\"'} answers nothing at all. The
        # quoting a TXT record needs on the wire is added by the server, not
        # by us.
        content = compose("TXT", [Rule(["10.0.0.0/8"], ["inside"]),
                                  Rule(["0.0.0.0/0"], ["outside"])])
        _type, rules = parse(content)
        self.assertEqual(rules[0].answers, ["inside"])


class NetworkTests(SimpleTestCase):
    def test_prefixes_are_normalised(self):
        # Somebody writing an address with a prefix means the network it is in.
        self.assertEqual(validate_network("10.0.0.1/8"), "10.0.0.0/8")
        self.assertEqual(validate_network(" 2001:db8::/32 "), "2001:db8::/32")

    def test_a_bare_address_is_accepted_as_a_host_route(self):
        self.assertEqual(validate_network("192.0.2.10"), "192.0.2.10/32")

    def test_nonsense_is_refused_with_an_example(self):
        with self.assertRaises(ValidationFailed) as caught:
            validate_network("the office")
        self.assertIn("10.0.0.0/8", str(caught.exception))


class ParseTests(SimpleTestCase):
    def test_a_hand_written_expression_is_left_alone(self):
        # Not ours to rewrite: it is live and it answers queries.
        self.assertIsNone(parse('A "ifportup(443, {\'192.0.2.1\'})"'))

    def test_something_that_is_not_a_lua_record_is_not_ours(self):
        self.assertIsNone(parse("192.0.2.10"))

    def test_whitespace_and_newlines_are_tolerated(self):
        content = (
            'A "view({\n'
            "  {{'10.0.0.0/8'}, {'10.1.2.3'}},\n"
            "  {{'0.0.0.0/0'}, {'203.0.113.10'}}\n"
            '})"'
        )
        query_type, rules = parse(content)
        self.assertEqual(query_type, "A")
        self.assertEqual(len(rules), 2)
        self.assertTrue(rules[-1].is_default)

    def test_only_what_the_rules_describe_completely_is_ours(self):
        default = "{{'0.0.0.0/0', '::/0'}, {'203.0.113.10'}}"
        for label, content in {
            "a branch calling a function":
                "A \"view({{{'10.0.0.0/8'}, {ifportup(443, {'10.1.2.3'})}}, " + default + "})\"",
            "an unknown branch between ours":
                "A \"view({{{'10.0.0.0/8'}, {'10.1.2.3'}}, somewhere(), " + default + "})\"",
            "no answer for everybody else": "A \"view({{{'10.0.0.0/8'}, {'10.1.2.3'}}})\"",
            "code after the view": "A \"view({" + default + "}) .. view({})\"",
            "a type without split answers": "MX \"view({" + default + "})\"",
        }.items():
            with self.subTest(label):
                self.assertIsNone(parse(content))
