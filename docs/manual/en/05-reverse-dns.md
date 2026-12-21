# 5. Reverse DNS

Reverse DNS gives an IP address a name (PTR record). Mail servers in particular
check it. In dnsmanager you work with the address itself and never need to know
the `in-addr.arpa` notation.

## Setting a PTR record

1. Open **Reverse DNS**.
2. Enter the **IP address** (IPv4 or IPv6) and the **host name**.
3. Choose **Set PTR**.

![Reverse DNS](../images/en/reverse.png)

The right reverse zone is found automatically. If the address already has a name,
the new one replaces it.

## The matching forward record

Receivers only trust a PTR if the name leads back to the same address. dnsmanager
takes care of that:

| Situation | What happens |
| --- | --- |
| The name is in a zone here, and the record is missing | It is created (with **Create the matching forward record** ticked) |
| The same, but that zone requires approval | The forward record waits for approval; the PTR is set already |
| The name is in a zone here that you may not edit | The PTR is refused, unless the name already leads to the address |
| The name is managed elsewhere and leads to the address | Accepted |
| The name is managed elsewhere and does not lead to the address | The PTR is refused: have the name created there first |

**Skip the forward-record check** is for names that will only be published later.

## All addresses of a zone

Click on a reverse zone to see its addresses, change them or remove them.

![A reverse zone](../images/en/reverse-zone.png)

**All records** leads to the ordinary view, for example for NS records.

## Creating a reverse zone

An administrator creates it like any other zone ([chapter 3](03-zones.md)):

| Network | Zone name |
| --- | --- |
| `192.0.2.0/24` | `2.0.192.in-addr.arpa` |
| `2001:db8::/32` | `8.b.d.0.1.0.0.2.ip6.arpa` |
| `192.0.2.0/25`, delegated by the provider | `0/25.2.0.192.in-addr.arpa`, or the spelling the provider uses |

Your provider has to delegate the reverse zone to your nameservers.

## Together with NetBox

If NetBox is connected and **Synchronise with IPAM** is on for the zone, names
are kept the same in both systems: a change here appears in NetBox and the other
way round. See [chapter 13](13-administration.md#ipam-synchronisation).
