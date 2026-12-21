# 9. Nameserver sets and secondaries

The PowerDNS in this installation is normally a **hidden primary**: zones are
edited here, but the public asks other servers, the secondaries. These copy the
zones from here. A nameserver set describes which secondaries these are. Every
zone follows a set.

## Creating a nameserver set

*Administration → Nameserver sets → New set.* At the first start there is already
a set **Default** with the nameservers from `.env`. Edit that one.

![Nameserver sets](../images/en/nameserver-sets.png)

![Settings of a set](../images/en/nameserver-set.png)

| Field | What to enter |
| --- | --- |
| **Default set** | Preselected for new zones |
| **This server's role** | *Hidden primary*, if the public does not ask this server. *Public primary*, if it is itself one of the public nameservers |
| **This server's public name** | Only for a public primary |
| **SOA primary** | For a hidden primary: the name of a public nameserver |
| **SOA contact address** | `hostmaster.example.com.` |
| **This primary's addresses** | The address of this server from which the secondaries fetch zones |
| **Allow zone transfer from** | The addresses of the secondaries |
| **TSIG keys allowed to transfer** | Optional, names of keys existing in PowerDNS |

Below that are the nameservers:

![Nameservers of a set](../images/en/nameserver-set-servers.png)

| Field | What to enter |
| --- | --- |
| **Host name** | As it should appear in the NS record |
| **Address** | Its IP address. Recommended, so that notification does not depend on name resolution |
| **How zones get there** | One of three ways, see below |
| **Publish as NS record** | Switch off for a server that gets a copy but should not be known |

## How zones get onto a secondary

### PowerDNS API: dnsmanager creates the zone there

The most convenient way if the secondary runs PowerDNS. On the secondary, in
`pdns.conf`:

```
secondary=yes
allow-notify-from=203.0.113.5
api=yes
api-key=a-long-random-value
webserver=yes
webserver-address=0.0.0.0
webserver-allow-from=203.0.113.5
```

`203.0.113.5` stands for the address of this installation. In the set, enter
**API URL** (`http://203.0.113.11:8081`) and **API key**. **The API has full
control over that nameserver.** Let only this server reach it, and put HTTPS in
front of it or use a VPN if the connection leaves your network.

Save, then choose **test** in the list of sets. It checks the connection.

### Autoprimary: the secondary creates the zone by itself

For secondaries whose API you do not want to open. On the secondary:

```
secondary=yes
autosecondary=yes
allow-notify-from=203.0.113.5
```

and once, with the name the secondary has in the NS records:

```bash
pdnsutil autoprimary add 203.0.113.5 ns2.example.com
```

The secondary then creates every zone it is notified about, as long as its name is
in the zone's NS records.

### Prepared manually

For other software, or a secondary operated by somebody else. Each zone has to be
created there by hand, with `203.0.113.5` as primary. Example for BIND:

```
zone "example.com" {
    type secondary;
    primaries { 203.0.113.5; };
    file "secondary/example.com";
};
```

## Checking the secondaries

Open a zone and choose **Secondaries**.

![Secondaries of a zone](../images/en/secondaries.png)

**Query the secondaries** asks every server over DNS and compares the serial.
*Answering with the zone* means that everything is in order.

**Prepare the secondaries** creates the zone where it is missing. On a secondary
managed through its API, a copy that still follows another primary is switched to
this one. You can repeat this safely.

A secondary may lag behind for a moment after a change. If it stays behind, see
[chapter 15](15-operation.md#a-secondary-has-old-data).

> The serial at the top of the page can be slightly lower than that of the
> secondaries. It is the stored value; PowerDNS counts up when answering. What
> counts is the state in the table.

## Changing a set later

Saving a set does not change existing zones. Either tick **Apply to every zone
using this set** when saving, or choose **Apply to zones** in the list. This
updates notification and transfer rights, but not the NS records.

**Replacing a public nameserver**, step by step:

1. Set up the new server and add it to the set. Apply the set to all zones.
2. Choose **Prepare the secondaries** in the zones and check that it answers.
3. In each zone, add an NS record for the new server and delete the one of the old
   server.
4. Have the registrar change the nameservers.
5. Wait at least two days. Then remove the old server from the set, apply the set
   again and switch the server off.

If the old server is managed through its API, dnsmanager refuses to remove it as
long as it has your zones. Tick **Delete our zones on servers that are removed** as
well. From that moment on the server answers for none of them, so do this only in
step 5.

Add the new server as an entry of its own, as in step 1. If you enter it over the
old one, that counts as removing the old one, also if the name stays the same.
If it is the same server and only its API moves to another host, enter the server's
**Address** and save, then change the API URL.

You can change how zones get onto a server at any time; its zones stay there. If it
is no longer managed through its API, you have to delete zones there by hand later.
dnsmanager tells you which ones when you delete a zone, the server or the set.

For many zones, step 3 can be done in one go. This makes the NS records of **all**
zones of the set match the set, so first switch **Publish as NS record** off for the
old server. With a token of an administrator:

```bash
curl -X POST -H "Authorization: Bearer dnsm_…" \
  "https://dnsmanager.example.com/api/v2/nameserver-sets/1/apply?update_ns_records=true"
```

The tick **Also rewrite the NS records at the apex** in the zone settings
does the same for one zone, also when you keep its set.
