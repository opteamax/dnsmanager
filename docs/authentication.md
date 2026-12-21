# Authentication

Authentication answers *who you are*. It never decides *what you may touch* —
that comes from dnsmanager's own groups and zone assignments
([permissions.md](permissions.md)). The two are separate on purpose: an
organisation whose identity provider has no useful groups and one whose
provider has all of them are administered the same way.

Enable providers by listing them in `AUTH_PROVIDERS`, in the order they should
appear on the sign-in page:

```
AUTH_PROVIDERS=oidc,local
```

A provider whose configuration is incomplete is still shown, greyed out, with
the reason — a sign-in button that silently disappears looks like an outage to
everybody who used it yesterday.

## Local accounts

Always available as a fallback, and the way the first administrator gets in.

| Variable | Default | Meaning |
| --- | --- | --- |
| `LOCAL_TOTP_POLICY` | `optional` | `off`, `optional` or `required`. |

With `required`, a local account without a second factor is sent to the
enrolment page and cannot reach anything else until it has one. TOTP is
standard RFC 6238 — any authenticator app works. The QR code is generated
inside the application; nothing is sent to a third party.

Until the code is entered, a signed-in session reaches nothing but the code
prompt and *Sign out* — not the enrolment page, not the API. Each code is
accepted once. Removing the factor asks for a current code from it, and so does
replacing it with a new device.

Setting up a factor also concerns what is signed in already: other sessions of
the account are asked for a code, and JWTs from before end. API tokens keep
working.

The TOTP secrets are stored encrypted with a key derived from `SECRET_KEY`.
**After a change of `SECRET_KEY` they cannot be read any more.** The accounts
still have their second factor, so nobody gets in with the password alone, but
no code is accepted either. Reset the factor of each affected account; it can
then sign in with its password and enrol again:

```bash
docker compose exec web python manage.py reset_second_factor alice
```

The same command helps somebody who has lost their device. API tokens keep
working throughout.

### Failed sign-ins

Every check of a password or a code counts failures per account and per
client address in a 15-minute window — on the login page, the code prompt and
`POST /api/v2/auth/token` alike. Over budget, the
attempt is refused without checking the secret, with the same answer as a
wrong one. Every spelling of a name that finds the account counts for that
account, an LDAP entry counts however it was found, and an IPv6 client counts
with its whole /64 network. Every failed attempt is in the audit log, whichever way it came.
The Django admin has no sign-in of its own; `/admin/login/` leads to the
normal page.

| Variable | Default | Meaning |
| --- | --- | --- |
| `THROTTLE_FAILURES_PER_USER` | `10` | Failures per account and window. |
| `THROTTLE_FAILURES_PER_IP` | `50` | Failures per client address and window. |
| `TRUST_X_REAL_IP` | `true` | Take the client address from `X-Real-IP`, which the bundled nginx sets. Set `false` if nothing in front of the app sets it. |

## Entra ID (and any other OIDC provider)

| Variable | Meaning |
| --- | --- |
| `OIDC_ISSUER` | `https://login.microsoftonline.com/<tenant-id>/v2.0` |
| `OIDC_CLIENT_ID` | Application (client) ID |
| `OIDC_CLIENT_SECRET` | Client secret |
| `OIDC_SCOPES` | `openid profile email` |
| `OIDC_GROUPS_CLAIM` | `groups` |
| `OIDC_REQUIRED_GROUP` | Group a user must be in to sign in at all |
| `OIDC_GROUP_MAP` | `idp-value:dnsmanager-group;…` (optional), see [below](#mapping-groups) |
| `OIDC_DISPLAY_NAME` | Button label |

### Setting up the app registration

1. **Entra admin centre → App registrations → New registration.**
   Name it (e.g. "dnsmanager"), single tenant unless you know otherwise.
2. **Redirect URI**: platform *Web*,
   `https://<your-host>/login/oidc/callback/`.
3. **Certificates & secrets → New client secret.** Note the *value* (not the
   id) — it is shown once. Put it in `OIDC_CLIENT_SECRET`.
4. **Token configuration → Add groups claim.** Choose *Security groups*, and
   under each token type select **Group ID** (the default) or
   *sAMAccountName*. Whichever you pick decides what goes into
   `OIDC_REQUIRED_GROUP`:
   - Group ID → the group's **object ID** (a GUID).
   - sAMAccountName → the group's **name**, e.g. `DNSAdmin`.
5. **API permissions**: `openid`, `profile`, `email` (delegated) are enough.
   No Graph permission is needed for the flow described here.
6. Set `OIDC_REQUIRED_GROUP` to the value from step 4 and restart the stack.

> **Group overage.** A user in more than ~200 groups gets a token with a
> `_claim_names` reference instead of the `groups` claim, and the required-group
> check will not find the group. Either scope the groups claim to *groups
> assigned to the application* (Token configuration → Add groups claim →
> "Groups assigned to the application"), or grant the application
> `GroupMember.Read.All` and resolve groups through Graph. dnsmanager reads the
> claim only; it does not call Graph.
>
> Until then such a user cannot sign in, and what the account can do otherwise
> is [suspended](#when-somebody-leaves).

Users are matched on the `sub` claim, so a rename or a new mail address does
not create a second account and does not lose anybody's zone assignments.

## LDAP / Active Directory

| Variable | Meaning |
| --- | --- |
| `LDAP_SERVER_URI` | `ldaps://dc.example.com`, or `ldap://` with StartTLS |
| `LDAP_START_TLS` | `true`. Encrypts an `ldap://` connection before any password is sent. `false` sends passwords in clear text. |
| `LDAP_BIND_DN` / `LDAP_BIND_PASSWORD` | Service account for the search (optional if anonymous search is allowed) |
| `LDAP_USER_SEARCH_BASE` | `OU=Users,DC=example,DC=com` |
| `LDAP_USER_FILTER` | `(sAMAccountName=%(user)s)` |
| `LDAP_REQUIRED_GROUP_DN` | Full DN of a group the user must be in |
| `LDAP_GROUP_MAP` | `group-dn:dnsmanager-group;…` (optional), see [below](#mapping-groups) |
| `LDAP_ID_ATTRIBUTE` | The attribute that identifies an entry for good. Empty: the first of `objectGUID`, `entryUUID`, `nsUniqueId` and `ipaUniqueID` that the entry has. |

The password is verified by binding as the user — the directory decides, and
no password hash is ever stored here.

The server's certificate is always verified. For a private certificate
authority, put its certificate where the containers can read it and name the
file in `LDAPTLS_CACERT`. If the TLS connection fails, nobody can sign in
through LDAP; there is no fallback to clear text.

Users are matched on the permanent identifier, so moving or renaming an entry
does not create a second account. Earlier versions matched on the DN. An
account from then is found by its DN at the next sign-in and gets the
permanent identifier; that works **once, and only while the DN is unchanged**.
Before entries are moved, or a DN is given to somebody else, let the people
concerned sign in once, or deactivate their accounts. If a second account has
been created already, copy its *External id* to the old account in the Django
admin and delete the second one.

A configured `LDAP_ID_ATTRIBUTE` that an entry does not have, or that the
service account may not read, is refused. A directory that offers no permanent
identifier at all falls back to the DN, with a warning in the log.

## SAML 2.0

| Variable | Meaning |
| --- | --- |
| `SAML_IDP_METADATA_URL` | The identity provider's metadata URL |
| `SAML_SP_ENTITY_ID` | `https://<your-host>/saml/metadata/` |
| `SAML_REQUIRED_GROUP` | Value required in the `groups`/`memberOf` attribute |
| `SAML_GROUP_MAP` | `idp-value:dnsmanager-group;…` (optional), see [below](#mapping-groups) |
| `SAML_ID_ATTRIBUTE` | Attribute that identifies a person for good. Empty: the name id does. |
| `SAML_NAME_ID_FORMAT` | The name id format to ask for. Default: the mail address, `urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress`. |

Service-provider metadata is served at `/saml/metadata/` for handing to the
identity provider; the assertion consumer service is `/saml/acs/`. Both answer
404 unless SAML is enabled and configured.

**Set a permanent identifier.** With the defaults an account belongs to a mail
address: a person whose address changes gets a second account, and whoever
gets the old address gets the old account.

- *New installation*: ask for a persistent name id with
  `SAML_NAME_ID_FORMAT=urn:oasis:names:tc:SAML:2.0:nameid-format:persistent`,
  or set `SAML_ID_ATTRIBUTE`. In Entra ID that is
  `http://schemas.microsoft.com/identity/claims/objectidentifier`.
- *Existing installation*: set `SAML_ID_ATTRIBUTE` and leave the name id as it
  is. At the next sign-in an account is found by its name id one last time and
  gets the permanent identifier. Changing `SAML_NAME_ID_FORMAT` instead gives
  everybody a new account.

An assertion without the configured attribute is refused.

A sign-in has to start here, with the button on the sign-in page. A response
nobody in that browser asked for is refused, so a tile in the identity
provider's portal has to link to `/login/saml/` rather than send an
assertion by itself. The answer has to arrive within 15 minutes and counts
once. Serve the application over HTTPS: browsers do not reliably return the
cookie this needs over plain HTTP.

The identity provider's metadata is read again every hour, and the last known
one is used for up to a day while it cannot be reached. Requests are not
signed; switch that requirement off for this client at the identity provider.

## Mapping groups

`OIDC_GROUP_MAP`, `LDAP_GROUP_MAP` and `SAML_GROUP_MAP` put people into
dnsmanager groups by their groups at the provider. Pairs are separated by
semicolons, the two names by a colon:

```
LDAP_GROUP_MAP=CN=dns,OU=Groups,DC=example,DC=com:Hostmasters;CN=ops,OU=Groups,DC=example,DC=com:Operators
```

Commas still separate pairs where no name contains one (`a:One,b:Two`). A
provider value with a colon in it needs the JSON form:

```
SAML_GROUP_MAP={"urn:example:dns": "Hostmasters"}
```

Membership of a mapped group follows the provider at every sign-in, in both
directions, and each change is in the audit log. Groups that are not in the map are left alone.

## When somebody leaves

The provider is asked at sign-in, not in between. Taking somebody out of the
required group, or closing their account at the provider, therefore does **not**
end at once what they have here:

- an open session lasts up to two weeks, a JWT up to 12 hours,
- **API tokens work until they expire or are revoked**, and they need not have
  an expiry date.

**To end access immediately, switch the account off** under *Administration →
Users*. Sessions, JWTs and API tokens stop with the next request.

If the person tries to sign in again and is refused because the required group
is missing, dnsmanager suspends the account's access by itself: its sessions and
JWTs end and its API tokens rest. The audit log shows it. The account is not
switched off. As soon as a sign-in succeeds again, for example after a mistake
in the groups has been corrected, the tokens work again. The page of the user
shows a suspension; turning the account into a local one ends it.

## Multi-factor with an external provider

dnsmanager does not add a second factor on top of an external identity: the
provider owns that policy, and a TOTP secret here would be ours to reset and
theirs to enforce. Configure MFA in Entra ID / your IdP.

## Accounts that existed before SSO

An external identity is matched by the provider's stable identifier. A
first sign-in creates a new account; it does **not** take over a local
account of the same name, because that would hand the account to whoever
holds that name at the identity provider. To migrate local accounts onto SSO
once, set `EXTERNAL_ADOPT_LOCAL_USERS=true` for the duration: then a local,
non-administrator account without an external id is adopted by the first
sign-in with its name. Administrators are never adopted.

## Superusers

A DNS administrator runs dnsmanager; a superuser can also open the Django admin
at `/admin/`. The first administrator is both. A superuser's account can only be
changed by another superuser: whoever sets its password could sign in with it.

## Deactivated accounts

An account an administrator deactivated stays deactivated, whatever the
identity provider says.

## API clients

Machine access uses personal API tokens (`Authorization: Bearer dnsm_…`) or a
JWT from `POST /api/v2/auth/token`. Both act as the user they belong to and
can reach exactly what that user can. A password change, and setting up,
replacing or removing a second factor, ends every JWT issued before it. See [api.md](api.md).
