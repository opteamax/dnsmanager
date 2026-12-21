# Reverse DNS

The PTR editor works by address, not by reverse name: you type `192.0.2.10`
and a host name, and the record lands in the right zone.

## What it handles

- **IPv4** — `10.2.0.192.in-addr.arpa.`
- **IPv6** — full nibble format under `ip6.arpa`, expanded and collapsed for
  you.
- **RFC 2317 classless delegation** — when the parent `/24` holds a CNAME into
  a delegated sub-zone (`0/25.2.0.192.in-addr.arpa`), the PTR is written in the
  sub-zone, where the CNAME leads. If only the sub-zone is hosted here and the
  `/24` is at your provider, the zone is found by its block: `0/25`, `0-25` and
  the range form `0-127` are understood.

The most specific zone wins. With both `2.0.192.in-addr.arpa` and
`0/25.2.0.192.in-addr.arpa` hosted here, the CNAMEs in the `/24` decide: an
address without one keeps its PTR in the `/24`, because that is where resolvers
look. Addresses below an NS delegation to other servers are refused.

## The forward-record rule

A PTR is one half of a pair, and the half that receiving mail servers actually
check is the forward record. So setting a PTR also makes sure the matching
A/AAAA exists:

| Situation | What happens |
| --- | --- |
| Forward zone hosted here, record missing | The A/AAAA record is created, and the interface says so. |
| Forward zone hosted here, but it requires approval | The A/AAAA record is queued and the answer says so. The PTR is set; until the request is approved, the two do not match. |
| Forward zone hosted here, record present | Nothing to do. |
| The name answers through split horizon | Accepted if any of its answers is the address. Otherwise **refused**: add the address for the right networks on the split-horizon page first. It is never added to the public answer. |
| Forward zone hosted here, but you may not edit it | Refused, naming the zone to ask its owner about — unless the name already resolves to the address. |
| Forward zone hosted here, but you may not even see it | Treated as hosted elsewhere. |
| Forward zone elsewhere, name resolves to the address | Accepted. |
| Forward zone elsewhere, name does not resolve | **Refused**: create the forward record in that zone first. |

"Elsewhere" includes a subdomain delegated to other servers by NS records in a
zone hosted here. A PTR that is refused leaves no forward record behind.

The split-horizon case and the last one can be overridden with *Skip the forward-record check* (`force`
in the API) for a name whose forward record is managed elsewhere and not yet
published.

## IPAM

Reverse zones with *Synchronise with IPAM* enabled keep NetBox in step in both
directions, in the background. See [ipam.md](ipam.md).
