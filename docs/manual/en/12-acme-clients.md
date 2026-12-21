# 12. acme.sh and certbot for other hosts

Your web and mail servers need certificates too. With **DNS validation** they do
not have to be reachable from the internet, and wildcard certificates are
possible. The program on the server creates a TXT record `_acme-challenge` for
this, waits for the check and removes it again.

This chapter shows how to set that up with acme.sh and certbot. For the
certificate of dnsmanager itself you need neither, see
[chapter 11](11-certificates.md).

## Where is the zone hosted?

The plugins were made for the Opteamax DNS service. dnsmanager answers the same
calls, so they work with zones in your own installation too. Only the address and
the token differ:

| The zone is hosted | Address of the API | Token |
| --- | --- | --- |
| **in your own dnsmanager** | `https://dnsmanager.example.com/api/v2` | starts with `dnsm_` |
| **at Opteamax** | none to enter, it is the default | starts with `oxt_` |

| Program | Plugin | Where it comes from |
| --- | --- | --- |
| acme.sh | `dns_opteamax` | included in acme.sh |
| certbot | `certbot-dns-opteamax`, **version 3.0.0 or later** | [GitHub](https://github.com/plieven/certbot-dns-opteamax) |

## Preparing dnsmanager

Skip this part if the zone is hosted at Opteamax. There you create the token in the
customer panel under **API-Tokens** and allow it the *DNS* area.

### 1. An account for this purpose only

That way a stolen token does as little harm as possible.

1. As an administrator, choose *Administration → Users → New user*, for example
   `acme`. Not a DNS administrator.
2. In the settings of the zone, under **Access**, give this user the level **Edit
   records**. Only in zones that need it.

This account can change all records of the zone. If that is too much, create a zone
`_acme-challenge.www.example.com` of its own, give the account access to that one
only, and delegate it with NS records in `example.com`. **This works with acme.sh
only**; certbot's plugin does not find such a zone.

### 2. A token

1. Sign in **as this user**, open your account at the top right and choose **Manage
   tokens**.
2. Enter a name, for example the host name of the server. Leave **Read only** off.
3. Choose **Create token** and copy the value. It is shown only this once.

![API tokens](../images/en/tokens.png)

### 3. Zones with four-eyes approval

A program cannot wait until a person has approved its record. An administrator can
therefore except the challenges:

*Zone → Settings →* tick **Except ACME challenges from approval**, then **Save**.

![Zone settings](../images/en/zone-settings.png)

Only TXT records whose name begins with `_acme-challenge` are then written at once.
Every other change still needs approval.

> **What you give up:** everybody who may edit records in this zone can then
> obtain certificates for its names without a second person. Check who has access
> before you tick it.

Without the exception, the plugins are refused at once with a message that says so.

### 4. The public nameservers have to work

The certificate authority asks the secondaries, not dnsmanager. Check them under
**Secondaries** in the zone.

## acme.sh

Run everything as `root` on the server that needs the certificate.

1. Install acme.sh, if you have not yet, and open a new terminal afterwards:

   ```bash
   curl https://get.acme.sh | sh -s email=hostmaster@example.com
   ```

2. Request the certificate:

   ```bash
   # Only for your own dnsmanager; leave this line out for zones at Opteamax
   export OPTEAMAX_Api="https://dnsmanager.example.com/api/v2"

   export OPTEAMAX_Token="dnsm_…"
   acme.sh --issue --server letsencrypt --dns dns_opteamax \
       -d example.com -d '*.example.com'
   ```

acme.sh remembers address and token for renewals. Before the check it asks public
DNS servers whether the record is visible. If the server cannot reach those, add
`--dnssleep 60` for a fixed wait instead.

3. Say where the files go and what to do afterwards. The directory has to exist:

   ```bash
   acme.sh --install-cert -d example.com \
       --key-file       /etc/nginx/tls/example.com.key \
       --fullchain-file /etc/nginx/tls/example.com.pem \
       --reloadcmd      "systemctl reload nginx"
   ```

Renewal is set up already: acme.sh creates a daily job when it is installed.

Plugin documentation:
[acme.sh wiki](https://github.com/acmesh-official/acme.sh/wiki/dnsapi2#dns_opteamax).

## certbot

1. Install certbot and the plugin in an environment of their own. A certbot from
   your distribution's packages does not see plugins installed with pip. `git` has
   to be installed.

   ```bash
   python3 -m venv /opt/certbot
   /opt/certbot/bin/pip install certbot dnspython \
       git+https://github.com/plieven/certbot-dns-opteamax.git
   /opt/certbot/bin/pip show certbot-dns-opteamax | grep Version
   ```

   The last line has to show **3.0.0 or later**. Older versions know neither tokens
   nor another address.

   With `dnspython` the plugin checks whether the record is visible on all
   nameservers. Without it, it always waits three minutes.

2. Create `/etc/letsencrypt/opteamax.ini`:

   ```ini
   dns_opteamax_token = dnsm_…
   # Only for your own dnsmanager; leave this line out for zones at Opteamax
   dns_opteamax_api_url = https://dnsmanager.example.com/api/v2
   ```

   Nobody else may read it:

   ```bash
   chmod 600 /etc/letsencrypt/opteamax.ini
   ```

3. Request the certificate:

   ```bash
   /opt/certbot/bin/certbot certonly \
       --authenticator dns-opteamax \
       --dns-opteamax-credentials /etc/letsencrypt/opteamax.ini \
       -d example.com -d '*.example.com'
   ```

   The files are then in `/etc/letsencrypt/live/example.com/`.

4. An installation with pip has no automatic renewal. Set it up in
   `/etc/cron.d/certbot`:

   ```
   17 3 * * * root /opt/certbot/bin/certbot renew -q --deploy-hook "systemctl reload nginx"
   ```

   Test it with `/opt/certbot/bin/certbot renew --dry-run`.

The plugin gives its records a lifetime of one hour. If a run is interrupted,
dnsmanager removes them by itself.

### Changing from version 2

Version 2 used a user name and password. Version 3 does not accept them any more.
Update the plugin with `pip install --upgrade`, replace the two lines in the INI file
by `dns_opteamax_token`, and, for your own dnsmanager, add `dns_opteamax_api_url`.

## If dnsmanager has a certificate of an internal authority

Both programs refuse an address whose certificate they do not trust:

- acme.sh: add `--ca-bundle /path/to/ca-bundle.pem`.
- certbot: put `SSL_CERT_FILE=/path/to/ca-bundle.pem` in front of the command, also
  in the cron job.

The file has to contain the public certificate authorities as well.

## Troubleshooting

Try with the test environment first; production locks you out for a while after
several failures. With acme.sh that is `--server letsencrypt_test`, with certbot
`--dry-run`.

| Message | Cause |
| --- | --- |
| `Could not find a zone for …` (acme.sh), `Could not find Opteamax domain id …` (certbot) | The account has no access to the zone, the zone is hosted elsewhere, or the address is missing |
| `Changes to … need approval` | The zone requires approval and challenges are not excepted, see [above](#3-zones-with-four-eyes-approval) |
| `Unauthorized`, `HTTP 401` | Token wrong, expired, revoked, or read-only |
| `HTTP 403` | The account may view the zone but not edit records |
| `Missing properties … dns_opteamax_username` (certbot) | The plugin is older than 3.0.0 |
| `CERTIFICATE_VERIFY_FAILED`, `curl … error code: 60` | dnsmanager's certificate is not trusted, see above |
| The certificate authority finds no or an old TXT record | The secondaries are behind, see [chapter 15](15-operation.md#a-secondary-has-old-data) |

Every record these programs write or remove is in the
[audit log](08-approvals-audit.md#audit-log), under the name of the account.
