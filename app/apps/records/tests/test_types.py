"""The record catalogue has to survive a round trip.

Whatever the editor composes must parse back into the same fields, or editing
an existing record silently loses part of it — the failure mode that makes
people stop trusting a DNS tool.
"""

from django.test import SimpleTestCase

from apps.core.exceptions import ValidationFailed
from apps.records.types import RECORD_TYPES, get_type, types_for_zone


class RoundTripTests(SimpleTestCase):
    CASES = [
        ("A", {"address": "192.0.2.10"}),
        ("AAAA", {"address": "2001:db8::10"}),
        ("CNAME", {"target": "www.example.com."}),
        ("MX", {"preference": 10, "exchange": "mail.example.com."}),
        ("NS", {"nameserver": "ns1.example.com."}),
        ("PTR", {"hostname": "host.example.com."}),
        ("SRV", {"priority": 10, "weight": 60, "port": 5060, "target": "sip.example.com."}),
        ("CAA", {"flags": 0, "tag": "issue", "value": "letsencrypt.org"}),
        ("SSHFP", {"algorithm": "4", "fp_type": "2", "fingerprint": "AABBCC"}),
        ("TLSA", {"usage": "3", "selector": "1", "matching_type": "1", "certificate": "AABB"}),
        ("DS", {"key_tag": 12345, "algorithm": "13", "digest_type": "2", "digest": "AABBCC"}),
        ("URI", {"priority": 10, "weight": 1, "target": "https://www.example.com/"}),
        ("HINFO", {"cpu": "AMD64", "os": "LINUX"}),
        ("HTTPS", {"priority": 1, "target": ".", "params": 'alpn="h2,h3"'}),
    ]

    def test_compose_then_parse_returns_the_same_values(self):
        for name, values in self.CASES:
            with self.subTest(type=name):
                record_type = get_type(name)
                content = record_type.compose(values)
                parsed = record_type.parse(content)
                recomposed = record_type.compose(parsed)
                self.assertEqual(content, recomposed)

    def test_txt_is_quoted_and_unquoted(self):
        txt = get_type("TXT")
        content = txt.compose({"text": "v=spf1 include:_spf.example.com -all"})
        self.assertEqual(content, '"v=spf1 include:_spf.example.com -all"')
        self.assertEqual(txt.parse(content)["text"], "v=spf1 include:_spf.example.com -all")

    def test_long_txt_is_split_into_255_byte_chunks(self):
        # A DKIM key is longer than a single DNS character-string may be; the
        # operator must be able to paste it whole.
        txt = get_type("TXT")
        value = "k=rsa; p=" + "A" * 400
        content = txt.compose({"text": value})
        self.assertGreater(content.count('"'), 2)
        self.assertEqual(txt.parse(content)["text"], value)

    def test_soa_keeps_field_order(self):
        soa = get_type("SOA")
        content = soa.compose({
            "primary": "ns1.example.com.", "hostmaster": "hostmaster.example.com.",
            "serial": 2026012001, "refresh": 10800, "retry": 3600,
            "expire": 604800, "minimum": 3600,
        })
        self.assertEqual(
            content,
            "ns1.example.com. hostmaster.example.com. 2026012001 10800 3600 604800 3600",
        )

    def test_naptr_quoting_survives_a_round_trip(self):
        naptr = get_type("NAPTR")
        values = {"order": 100, "preference": 10, "flags": "U", "service": "E2U+sip",
                  "regexp": "!^.*$!sip:info@example.com!", "replacement": "."}
        parsed = naptr.parse(naptr.compose(values))
        self.assertEqual(parsed["service"], "E2U+sip")
        self.assertEqual(parsed["regexp"], "!^.*$!sip:info@example.com!")


# What PowerDNS 5.0 stores and reports for each type, checked against a server.
# MD, MF, A6, WKS and SIG are refused by that version and marked as not supported.
WIRE = {
    "A": ["192.0.2.10"],
    "AAAA": ["2001:db8::10"],
    "CNAME": ["www.example.com.", "5.0/25.2.0.192.in-addr.arpa."],
    "MX": ["10 mail.example.com.", "0 ."],
    "TXT": ['"v=spf1 include:_spf.example.com -all"', '"say \\"hi\\"; c:\\\\dir"', '"café"',
            '"' + "a" * 255 + '" "' + "b" * 100 + '"',
            # Not representable as plain text, so these keep their quotes.
            '"bin\\255\\000"', '"line\\010break"', '" spaces "', '""', '"\\"quoted\\""'],
    "NS": ["ns1.example.com."],
    "PTR": ["host.example.com."],
    "ALIAS": ["cdn.example.net."],
    "SRV": ["10 60 5060 sip.example.com."],
    "SVCB": ['1 . mandatory=alpn,port alpn=h2 no-default-alpn port=443 '
             'ipv4hint=192.0.2.1,192.0.2.2 ech="AQID" ipv6hint=2001:db8::1 key65000="a b"',
             "0 www.example.com."],
    "HTTPS": ["1 . alpn=h2,h3"],
    "NAPTR": ['100 10 "U" "E2U+sip" "!^(.*)$!sip:\\\\1@example.com!" .',
              '100 10 "S" "SIP+D2U" "" _sip._udp.example.com.'],
    "URI": ['10 1 "https://www.example.com/a\\"b"', '10 1 "https://' + "a" * 400 + '"'],
    "KX": ["10 k.example.com."],
    "DNAME": ["new.example.net."],
    "CAA": ['0 issue "letsencrypt.org"', '128 issue ";"', '0 iodef "mailto:a@example.com"'],
    "TLSA": ["3 1 1 " + "ab" * 32],
    "SSHFP": ["4 2 " + "ab" * 32],
    "SMIMEA": ["3 0 1 " + "ab" * 32],
    "OPENPGPKEY": ["AQIDBA=="],
    "CERT": ["1 0 0 AQIDBA=="],
    "IPSECKEY": ["10 1 2 192.0.2.38 AQNRU3mG", "10 2 2 2001:db8::1 AQNRU3mG",
                 "10 3 2 gw.example.com. AQNRU3mG", "10 0 2 AQNRU3mG", "10 1 0 192.0.2.38"],
    "DHCID": ["AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA="],
    "SOA": ["ns1.example.com. john\\.doe.example.com. 2026012001 10800 3600 604800 3600"],
    "LOC": ["42 21 54.000 N 71 6 18.000 W -24.00m 1.00m 10000.00m 10.00m"],
    "HINFO": ['"AMD \\"64\\"" "LIN\\\\UX"'],
    "RP": ["john\\.doe.example.com. txt.example.com.", "a+b.example.com. ."],
    "AFSDB": ["1 afs.example.com."],
    "EUI48": ["00-11-22-33-44-5f"],
    "EUI64": ["00-11-22-33-44-55-66-7f"],
    "NID": ["10 0014:4FFF:FF20:EE64"],
    "L32": ["10 10.1.2.0"],
    "L64": ["10 2001:0DB8:1140:1000"],
    "LP": ["10 l64.example.com."],
    "APL": ["1:192.0.2.0/24 !1:192.0.2.128/25"],
    "CSYNC": ["66 3 A NS AAAA"],
    "DS": ["12345 13 2 " + "ab" * 32],
    "DNSKEY": ["257 3 13 AQIDBA=="],
    "CDS": ["12345 13 2 " + "ab" * 32],
    "CDNSKEY": ["257 3 13 AQIDBA=="],
    "NSEC3PARAM": ["1 0 0 -", "1 0 0 ab"],
    "RRSIG": ["A 13 3 300 20260101000000 20251201000000 12345 example.com. AQIDBA=="],
    "NSEC": ["b.example.com. A RRSIG NSEC"],
    "NSEC3": ["1 0 0 - 2vptu5timamqttgl4luu9kg21e0aor3s A RRSIG"],
    "ZONEMD": ["2026012001 1 1 " + "ab" * 48],
    "DLV": ["12345 13 2 " + "ab" * 32],
    "KEY": ["256 3 13 AQIDBA=="],
    "SIG": ["A 13 3 300 20260101000000 20251201000000 12345 example.com. AQIDBA=="],
    "SPF": ['"v=spf1 -all"', '"' + "a" * 255 + '" "b"'],
    "MB": ["h.example.com."],
    "MG": ["a\\.b.example.com."],
    "MR": ["a\\.b.example.com."],
    "MINFO": ["a\\.b.example.com. c.example.com."],
    "MD": ["h.example.com."],
    "MF": ["h.example.com."],
    "RKEY": ["0 3 8 AQIDBA=="],
    "A6": ["64 ::1 x.example.com."],
    "WKS": ["192.0.2.1 tcp smtp http"],
    "TKEY": ["hmac-sha256. 0 0 3 0 0 0"],
    "TSIG": ["hmac-sha256. 0 300 0 0 0 0"],
    "LUA": ["A \"ifportup(443, {'192.0.2.10', '192.0.2.11'})\"",
            "TXT \";return 'a\\\\tb'\"", "A \"view({\" \"})\""],
}


class StoredContentTests(SimpleTestCase):
    """Opening a record and saving it untouched must not change it."""

    def test_every_type_has_a_sample(self):
        self.assertEqual(set(WIRE), {rt.name for rt in RECORD_TYPES})

    def test_parse_then_compose_returns_the_stored_content(self):
        for name, contents in WIRE.items():
            for content in contents:
                with self.subTest(type=name, content=content[:60]):
                    record_type = get_type(name)
                    values = record_type.parse(content)
                    self.assertEqual(record_type.compose(values), content)
                    self.assertEqual(record_type.parse(record_type.compose(values)), values)


class TextTests(SimpleTestCase):
    def setUp(self):
        self.txt = get_type("TXT")

    def test_decimal_escapes_are_bytes_of_the_text(self):
        self.assertEqual(self.txt.parse('"caf\\195\\169"')["text"], "café")
        # A character cut in half by the chunk boundary.
        self.assertEqual(self.txt.parse('"caf\\195" "\\169"')["text"], "café")

    def test_typed_backslashes_are_literal(self):
        for text in ("a\\195b", "back\\\\slash", 'a "quoted" word', "tab\there"):
            with self.subTest(text=text):
                self.assertEqual(self.txt.parse(self.txt.compose({"text": text})), {"text": text})

    def test_a_value_pasted_with_its_quotes_is_the_value_inside(self):
        for pasted in ('"v=DKIM1; k=rsa; " "p=MIIB"',
                       '( "v=DKIM1; k=rsa; "\n\t  "p=MIIB" )',
                       '"v=DKIM1; k=rsa; "\r\n"p=MIIB"'):
            with self.subTest(pasted=pasted):
                self.assertEqual(self.txt.compose({"text": pasted}), '"v=DKIM1; k=rsa; p=MIIB"')

    def test_line_breaks_of_a_wrapped_value_are_removed(self):
        self.assertEqual(self.txt.compose({"text": "v=DKIM1; p=MII\r\nBIj"}),
                         '"v=DKIM1; p=MIIBIj"')

    def test_quotes_within_a_text_do_not_make_it_a_quoted_value(self):
        # Reading only the quoted part would drop the rest without a word.
        self.assertEqual(self.txt.parse('x "y" z')["text"], 'x "y" z')

    def test_a_single_string_column_is_never_split(self):
        with self.assertRaises(ValidationFailed):
            get_type("HINFO").compose({"cpu": "a" * 256, "os": "b"})

    def test_text_that_cannot_be_encoded_is_refused(self):
        with self.assertRaises(ValidationFailed):
            self.txt.compose({"text": "\ud800"})


class ServerFormatTests(SimpleTestCase):
    """PowerDNS refuses content that is not spelled its own way."""

    def test_input_is_brought_into_the_form_the_server_accepts(self):
        cases = [
            ("DS", {"key_tag": 1, "algorithm": "13", "digest_type": "2", "digest": "AB CD"},
             "1 13 2 abcd"),
            ("HTTPS", {"priority": 1, "target": ".", "params": 'port="8443" alpn="h2,h3"'},
             "1 . alpn=h2,h3 port=8443"),
            ("CSYNC", {"soa_serial": 66, "flags": 3, "types": "NS A AAAA"}, "66 3 A NS AAAA"),
            ("LOC", {"lat_deg": 42, "lat_min": 0, "lon_deg": 71, "lon_min": 0,
                     "lat_hemisphere": "N", "lon_hemisphere": "W",
                     "altitude": "0"},
             "42 0 0.000 N 71 0 0.000 W 0.00m 1.00m 10000.00m 10.00m"),
            ("IPSECKEY", {"precedence": 10, "gateway_type": "3", "algorithm": "2",
                          "gateway": "gw.example.com", "public_key": "AQID"},
             "10 3 2 gw.example.com. AQID"),
            ("NAPTR", {"order": 1, "preference": 1, "flags": "S",
                       "replacement": "_sip._udp.example.com"},
             '1 1 "S" "" "" _sip._udp.example.com.'),
            ("LUA", {"query_type": "a", "expression": "ifportup(443, {'192.0.2.1'})"},
             "A \"ifportup(443, {'192.0.2.1'})\""),
        ]
        for name, values, expected in cases:
            with self.subTest(type=name):
                self.assertEqual(get_type(name).compose(values), expected)

    def test_malformed_values_are_explained(self):
        cases = [
            ("HTTPS", {"priority": 1, "target": ".", "params": 'alpn="h2'}),
            ("CSYNC", {"soa_serial": 66, "flags": 3, "types": "NS NOPE"}),
            ("LUA", {"query_type": "A", "expression": 'return "x"'}),
            ("LOC", {"lat_deg": 1, "lat_min": 0, "lon_deg": 1, "lon_min": 0,
                     "lat_hemisphere": "N", "lon_hemisphere": "E",
                     "altitude": "high"}),
            ("IPSECKEY", {"precedence": 1, "gateway_type": "1", "algorithm": "2",
                          "gateway": "gw.example.com"}),
        ]
        for name, values in cases:
            with self.subTest(type=name), self.assertRaises(ValidationFailed):
                get_type(name).compose(values)

    def test_fields_separated_by_several_spaces(self):
        self.assertEqual(get_type("MX").parse("10  mail.example.com.")["exchange"],
                         "mail.example.com.")


class ValidationTests(SimpleTestCase):
    def test_a_mailbox_may_have_an_escaped_dot_in_its_local_part(self):
        soa = get_type("SOA").field("hostmaster")
        self.assertEqual(soa.clean("john\\.doe.example.com"), "john\\.doe.example.com.")
        for bad in ("john@example.com", "a b.example.com", "x..example.com", "a\\b.example.com"):
            with self.subTest(value=bad), self.assertRaises(ValidationFailed):
                soa.clean(bad)

    def test_a_slash_is_for_names_below_arpa_only(self):
        target = get_type("CNAME").field("target")
        self.assertEqual(target.clean("5.0/25.2.0.192.in-addr.arpa"),
                         "5.0/25.2.0.192.in-addr.arpa.")
        for bad in ("a/b.example.com", "a/b", "0/25.arpa.example.com", "x..", "a..arpa"):
            with self.subTest(value=bad), self.assertRaises(ValidationFailed):
                target.clean(bad)

    def test_a_cname_is_offered_in_reverse_zones(self):
        self.assertIn("CNAME", {rt.name for rt in types_for_zone(is_reverse=True)})


    def test_bad_address_is_rejected_with_an_actionable_message(self):
        with self.assertRaises(ValidationFailed) as caught:
            get_type("A").compose({"address": "not-an-ip"})
        self.assertIn("IPv4", str(caught.exception))

    def test_missing_required_field_is_named(self):
        with self.assertRaises(ValidationFailed) as caught:
            get_type("MX").compose({"preference": 10})
        self.assertIn("Mail server", str(caught.exception))

    def test_out_of_range_preference_is_rejected(self):
        with self.assertRaises(ValidationFailed):
            get_type("MX").compose({"preference": 99999, "exchange": "mail.example.com."})

    def test_unknown_type_is_an_error(self):
        with self.assertRaises(ValidationFailed):
            get_type("NOTATYPE")

    def test_hostnames_are_made_absolute(self):
        content = get_type("CNAME").compose({"target": "www.example.com"})
        self.assertTrue(content.endswith("."))


class SubmittedValueTests(SimpleTestCase):
    """The API passes on whatever JSON it was sent."""

    def test_values_of_the_wrong_type_are_refused(self):
        for rtype, values in (
            ("MX", {"preference": 10, "exchange": 1}), ("TXT", {"text": 5}),
            ("TXT", {"text": ["a"]}), ("TXT", {"text": "a\0b"}),
            ("A", {"address": 5}), ("A", {"address": True}), ("AAAA", {"address": 5}),
            ("AAAA", {"address": "fe80::1%eth0"}),
            ("MX", {"preference": float("inf"), "exchange": "mail.example.com."}),
            ("MX", {"preference": float("nan"), "exchange": "mail.example.com."}),
            ("MX", {"preference": 1.5, "exchange": "mail.example.com."}),
            ("MX", {"preference": True, "exchange": "mail.example.com."}),
            ("MX", {"preference": {}, "exchange": "mail.example.com."}),
            ("SSHFP", {"algorithm": ["4"], "fp_type": "2", "fingerprint": "ab"}),
        ):
            with self.subTest(rtype=rtype, values=values), self.assertRaises(ValidationFailed):
                get_type(rtype).compose(values)

    def test_numbers_are_fine_where_a_number_is_meant(self):
        self.assertEqual(get_type("SSHFP").compose(
            {"algorithm": 4, "fp_type": 2, "fingerprint": "ab"}), "4 2 ab")
        self.assertEqual(get_type("MX").compose(
            {"preference": "10", "exchange": "mail.example.com."}), "10 mail.example.com.")


class CatalogueTests(SimpleTestCase):
    def test_types_powerdns_refuses_are_not_offered(self):
        offered = {rt.name for rt in types_for_zone(is_reverse=False, include_managed=True)}
        self.assertFalse({"MD", "MF", "A6", "WKS", "SIG"} & offered)

    def test_every_type_has_a_summary_and_at_least_one_field(self):
        for record_type in RECORD_TYPES:
            with self.subTest(type=record_type.name):
                self.assertTrue(str(record_type.summary))
                self.assertTrue(record_type.fields)

    def test_type_names_are_unique(self):
        names = [rt.name for rt in RECORD_TYPES]
        self.assertEqual(len(names), len(set(names)))

    def test_the_common_types_are_all_present(self):
        names = {rt.name for rt in RECORD_TYPES}
        for expected in ("A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "PTR", "CAA",
                         "SOA", "DNSKEY", "DS", "TLSA", "SSHFP", "SVCB", "HTTPS", "LUA",
                         "ALIAS", "NAPTR", "LOC", "DNAME", "CDS", "CDNSKEY", "NSEC3PARAM"):
            self.assertIn(expected, names)


class TxtChunkingTests(SimpleTestCase):
    """Chunks are cut in the value, then escaped — never the other way round."""

    def test_an_escape_is_never_cut_in_half(self):
        import re

        from apps.records.fields import quoted_strings, unquote_strings

        value = "a" * 254 + '"' + "b" * 10
        rendered = quoted_strings(value)
        self.assertEqual(unquote_strings(rendered), value)
        chunks = re.findall(r'"((?:[^"\\]|\\.)*)"', rendered)
        self.assertEqual(len(chunks), 2)
        self.assertEqual(" ".join(f'"{c}"' for c in chunks), rendered,
                         "every chunk is a complete, well-formed string")

    def test_multibyte_characters_survive_a_boundary(self):
        from apps.records.fields import quoted_strings, unquote_strings

        value = "a" * 254 + "ü" + "z"
        self.assertEqual(unquote_strings(quoted_strings(value)), value)
