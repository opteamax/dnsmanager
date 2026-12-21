# dnsmanager user manual

[Deutsche Fassung](../de/README.md)

This manual takes you from an empty host to daily work with dnsmanager. Every
screenshot shows a demonstration installation with example names and addresses.

| Chapter | For whom | What it covers |
| --- | --- | --- |
| [1. Installation](01-installation.md) | Operators | Host, secrets, first start, first sign-in, going live |
| [2. First steps](02-first-steps.md) | Everybody | Signing in, second factor, language, finding your way around |
| [3. Zones](03-zones.md) | Everybody | Creating, configuring, exporting and deleting zones |
| [4. Records](04-records.md) | Everybody | The record editor, TTL, records with a start or an end |
| [5. Reverse DNS](05-reverse-dns.md) | Everybody | PTR records by address |
| [6. Split horizon](06-split-horizon.md) | Administrators | Different answers for internal and external clients |
| [7. Import and export](07-import-export.md) | Everybody | Zone files, archives, migrations |
| [8. Approvals and audit log](08-approvals-audit.md) | Everybody | Four-eyes approval, who changed what |
| [9. Nameserver sets and secondaries](09-nameservers.md) | Administrators | Getting zones onto the public nameservers |
| [10. DNSSEC](10-dnssec.md) | Zone managers | Signing, DS records, key rollovers |
| [11. Certificates for dnsmanager](11-certificates.md) | Administrators | HTTPS for this installation |
| [12. acme.sh and certbot](12-acme-clients.md) | Server operators | Certificates for other hosts by DNS validation |
| [13. Administration](13-administration.md) | Administrators | Users, groups, sign-in providers, appearance, notifications, IPAM |
| [14. API](14-api.md) | Developers | Tokens and examples |
| [15. Operation and troubleshooting](15-operation.md) | Operators | Backup, upgrade, monitoring, common problems |

The manual describes how to use dnsmanager. The [technical reference](../../README.md)
(English only) explains every setting and the reasons behind the behaviour.

## Terms

| Term | Meaning |
| --- | --- |
| Zone | A domain, or part of one, that is managed as a unit, such as `example.com` |
| Record | One entry in a zone, such as the address of `www` |
| Apex | The zone's own name. Written as `@` |
| TTL | How long other DNS servers may remember an answer, in seconds |
| Primary | The nameserver on which zones are edited. Here: the PowerDNS in this installation |
| Hidden primary | A primary that is not published. Only the secondaries talk to it |
| Secondary | A nameserver that copies zones from the primary and answers the public |
| NOTIFY | The message by which the primary tells secondaries about a change |
