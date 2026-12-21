# IPAM synchronisation (NetBox)

Reverse DNS and IPAM hold the same fact — the name of an address — and both
are edited by people. dnsmanager keeps them in step in both directions.

```
NETBOX_ENABLED=true
NETBOX_URL=https://netbox.example.com
NETBOX_TOKEN=…            # needs write access to ipam.ip-address
NETBOX_POLL_INTERVAL=300  # seconds; a schedule chosen in the Django admin wins
```

The interval is in whole minutes, one at least, and is applied when the web
container starts. The job is *dnsmanager: pull IPAM changes* under *Periodic
tasks* in the Django admin. If you give it another schedule there, that one stays
and the variable no longer has any effect. To go back, delete the job and restart
the web container.

dnsmanager notes in the description of the job that its interval comes from the
variable. A job with an interval in minutes and an empty description is taken for
one that an earlier version created: it follows the variable from the next start
on. So after an upgrade from a version before 1.0.0, choose an interval of your
own again if you had set one in minutes; those versions reset it at every start.

The token needs `ipam.view_ipaddress` and `ipam.change_ipaddress`. Both kinds
work: the current version 2 tokens, entered in full as `nbt_<key>.<token>`, and
the older version 1 tokens, which NetBox has deprecated. Only
addresses inside reverse zones hosted here, with *Synchronise with IPAM*
enabled on the zone, are ever touched.

## Which way things flow

- **dnsmanager → NetBox**: a PTR change is pushed asynchronously, so a slow or
  unreachable NetBox never makes a successful DNS change look like a failure.
  A change NetBox could not take is kept and sent again on every run of the
  periodic job until it arrives. If NetBox has no object for the address, the
  PTR is still set and *Administration → IPAM synchronisation* says the address
  is not in IPAM — objects are not invented, because status, tenant and VRF are
  the IPAM owner's decisions.
- **NetBox → dnsmanager**: a periodic job asks NetBox for addresses changed
  since the last complete run, however long ago that was, and applies renamed
  `dns_name` values to the PTR records. Only the name that was renamed is
  exchanged; further PTRs of the address stay.

Clearing a `dns_name` in NetBox removes the PTR only if both sides had that
name before. An address that never had a name in NetBox keeps its PTR.

On a zone with four-eyes approval a name from NetBox becomes a change request
like any other. It is requested once; a name that was rejected is not requested
again until NetBox has a different one.

### Several objects for one address

NetBox can hold an address more than once, in different VRFs for example. The
object that has been synchronised so far then remains the one that counts. If
none has, neither side is changed: the address is listed under *Not
synchronised yet* until NetBox has only one object for it.

An object that was deleted in NetBox and created again without a name does not
remove the PTR.

### Large changes

The periodic job first notes every address that has changed, then works through
them for a few minutes at most. What is left, for example after a bulk edit in
NetBox, follows with the next runs, also if the worker was restarted in between.
Only one run is active at a time.

## Conflicts

Last writer wins: the side whose change is newer prevails. Where both changed
between two synchronisations, the loser is recorded as a conflict with what
each side held, visible under *Administration → IPAM synchronisation*, and the
overruled change appears in the audit log. A conflict stays listed until an
administrator marks it as seen.

An edit of other fields of the NetBox object is not a change of its name.

Changes applied from NetBox are attributed to a built-in `ipam-sync` account,
so nothing in the log looks as if a person made it. The account is disabled and
has no rights; *Synchronise with IPAM* on the zone is what permits the change.

## Forward records

NetBox names drive **PTR records only**. A forward A/AAAA is created when a
PTR is set through dnsmanager ([reverse-dns.md](reverse-dns.md)), but a
`dns_name` changed in NetBox does not rewrite forward records — a
NetBox-driven forward record would quietly overwrite service records that have
nothing to do with the device's name.
