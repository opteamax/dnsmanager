# 11. Certificates for dnsmanager

This chapter is about HTTPS for the interface and the API of this installation.
For certificates of *other* servers see [chapter 12](12-acme-clients.md).

*Administration → Certificates* shows the certificates and their remaining time.

![Certificates](../images/en/certificates.png)

## Which way suits you?

| Situation | Mode |
| --- | --- |
| The host can be reached from the internet on port 80 | **Automatic (ACME)** with HTTP validation |
| It cannot, but the zone of its name is managed in this dnsmanager | **Automatic (ACME)** with DNS validation |
| It cannot, and the zone is managed by another provider | **Automatic via acme.sh** |
| Your company has its own certificate authority | **Key and CSR here** |
| You already have a certificate and its key | **Key and certificate uploaded** |

## Automatic with Let's Encrypt

### 1. Create an account with the certificate authority

This is needed only once.

1. Choose **Add an account**.
2. Enter any name and your **email address**.
3. Choose the certificate authority. For a first attempt, take *Let's Encrypt —
   staging (for testing)*: it issues certificates browsers do not trust, but does
   not lock you out after failed attempts.
4. Accept the terms of service and choose **Save and register**.

![New account](../images/en/acme-account.png)

Once everything works, change the same account to *Let's Encrypt* and request the
certificate again.

### 2. Create the certificate

![New certificate](../images/en/certificate-new.png)

1. Choose **New certificate**.
2. Enter a short name and, under **Domains**, `dnsmanager.example.com`.
3. Leave the mode at **Automatic (ACME / Let's Encrypt)** and choose your account.
4. Choose the **validation**:

| Validation | Requirements |
| --- | --- |
| **HTTP** | The name points to this host, and port 80 can be reached from everywhere |
| **DNS** | The zone is managed here and its public nameservers are working. Also suitable for wildcards such as `*.example.com` |

5. Choose **Save**.

### 3. Request it

Choose **Request certificate** on the next page. The page updates by itself. HTTP
validation takes seconds, DNS validation up to a few minutes.

![An issued certificate](../images/en/certificate.png)

With several certificates, **Use for the interface** determines which one is used
when no name matches.

From now on, unencrypted requests are redirected to HTTPS, and the certificate is
renewed by itself 30 days before it expires.

### If it does not work

The answer of the certificate authority is on the certificate's page. The most
common reasons:

| Message | What to do |
| --- | --- |
| *Connection refused*, *Timeout* | Port 80 cannot be reached. Check the firewall and `HTTP_PORT=80` |
| *NXDOMAIN*, *no valid A records* | The name does not exist publicly. Create the record, check the delegation |
| *CAA record … prevents issuance* | A CAA record of the domain does not allow this certificate authority |
| *too many failed authorizations* | Wait, and test with staging |

## Automatic via acme.sh

For DNS providers that the built-in client does not know. acme.sh is part of the
installation and knows more than a hundred.

1. Create a certificate with the mode **Automatic via acme.sh**.
2. **acme.sh CA**: `letsencrypt`, or `letsencrypt_test` for testing.
3. **CA account email**: your address.
4. **acme.sh DNS API**: the name of the plugin, from the
   [list of acme.sh](https://github.com/acmesh-official/acme.sh/wiki/dnsapi).
5. **DNS API credentials**: the variables the plugin expects, one per line.

For example, if the zone is hosted at Opteamax:

```
DNS API:       dns_opteamax
Credentials:   OPTEAMAX_Token=oxt_…
```

The credentials are stored encrypted and not shown again. acme.sh itself keeps a
copy in clear text on the certificate volume, which only dnsmanager can read. Treat
backups of that volume as secret.

## With your own certificate authority

1. Create a certificate with the mode **Key and CSR here**.
2. Fill in the details your certificate authority asks for and choose **Create key
   and CSR**.
3. Choose **Download the CSR** and have it signed.
4. Insert the signed certificate **together with the intermediate certificates**
   under **Install a certificate**.

![Key and CSR](../images/en/certificate-csr.png)

The private key never leaves the host. These certificates are not renewed by
themselves; when the end comes close, there is an entry in the history. Create a
new CSR in time. The old certificate stays in use until the new one is there.

## Uploading an existing certificate

Choose the mode **Key and certificate uploaded** and insert both in PEM format.
The key must not have a password, and an RSA key needs at least 2048 bits.
dnsmanager checks that the two belong together and that all names are covered.
