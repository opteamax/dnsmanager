"""Reverse-zone maths: the part that is easy to get subtly wrong."""

from django.test import SimpleTestCase

from apps.records.reverse import (
    address_from_reverse_name,
    candidate_zone_names,
    describe_block,
    reverse_name,
)


class ReverseNameTests(SimpleTestCase):
    def test_ipv4(self):
        self.assertEqual(reverse_name("192.0.2.10"), "10.2.0.192.in-addr.arpa.")

    def test_ipv6_expands_to_nibbles(self):
        self.assertTrue(reverse_name("2001:db8::1").endswith(".ip6.arpa."))
        self.assertEqual(len(reverse_name("2001:db8::1").rstrip(".").split(".")), 34)

    def test_round_trip_ipv4(self):
        self.assertEqual(address_from_reverse_name("10.2.0.192.in-addr.arpa."), "192.0.2.10")

    def test_round_trip_ipv6(self):
        pointer = reverse_name("2001:db8::1")
        self.assertEqual(address_from_reverse_name(pointer), "2001:db8::1")

    def test_rfc2317_name_still_yields_the_address(self):
        # 0/25 is the delegated block, not an octet — dropping it is what makes
        # classless delegation work.
        self.assertEqual(
            address_from_reverse_name("5.0/25.2.0.192.in-addr.arpa."), "192.0.2.5"
        )

    def test_a_forward_name_is_not_a_reverse_name(self):
        self.assertIsNone(address_from_reverse_name("www.example.com."))

    def test_candidates_are_most_specific_first(self):
        candidates = candidate_zone_names("192.0.2.10")
        self.assertEqual(candidates[0], "2.0.192.in-addr.arpa.")
        self.assertIn("0.192.in-addr.arpa.", candidates)


class DescribeBlockTests(SimpleTestCase):
    def test_ipv4_slash_24(self):
        self.assertEqual(describe_block("2.0.192.in-addr.arpa."), "192.0.2.0/24")

    def test_ipv4_slash_16(self):
        self.assertEqual(describe_block("0.192.in-addr.arpa."), "192.0.0.0/16")

    def test_ipv6(self):
        self.assertEqual(describe_block("8.b.d.0.1.0.0.2.ip6.arpa."), "2001:db8::/32")

    def test_rfc2317(self):
        self.assertEqual(describe_block("0/25.2.0.192.in-addr.arpa."), "192.0.2.0/25")
