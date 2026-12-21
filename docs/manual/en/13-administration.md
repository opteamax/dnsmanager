# 13. Administration

Everything here needs a DNS administrator. Open **Administration**.

![Administration](../images/en/admin.png)

## Users

![Users](../images/en/users.png)

**New user** creates a local account. For an existing one choose **Edit**.

![Editing a user](../images/en/user-edit.png)

| Field | Meaning |
| --- | --- |
| **Active** | Switch off to lock somebody out. Better than deleting, because the history keeps its names |
| **DNS administrator** | May do everything in all zones, and manage this installation. Give this to few people |
| **Language** | Fixed language, or *Follow the browser* |
| **Password** | Leave empty to keep the current one |

A new user sees no zones yet. Add them to a group, or give them access to a zone
directly.

### Resetting a second factor

If somebody has lost their device, run this on the host:

```bash
docker compose exec web python manage.py reset_second_factor alice
```

Make sure that the request really comes from this person. They can then sign in
with the password and set up a new device.

## Groups

Give zones to groups rather than to individuals. When somebody joins or leaves,
you then only change the membership.

![Editing a group](../images/en/group-edit.png)

1. Create a group with **New group**.
2. Add people: open the user, choose the group, **Add to group**.
3. Give the group access: in the [settings of the zone](03-zones.md#zone-settings).

A proven division:

| Group | Level |
| --- | --- |
| Web team | *Edit records* on the website zones |
| Reviewers | *Approve* on zones with four-eyes approval |
| DNS team | *Manage zone* on all zones |

## Sign-in with single sign-on

Besides local accounts, sign-in by OpenID Connect (for example Microsoft Entra ID
or Keycloak), LDAP/Active Directory and SAML is possible. It is configured in
`.env`:

```
AUTH_PROVIDERS=oidc,local
```

An example for Entra ID:

```
OIDC_DISPLAY_NAME=Sign in with Microsoft
OIDC_ISSUER=https://login.microsoftonline.com/<tenant-id>/v2.0
OIDC_CLIENT_ID=…
OIDC_CLIENT_SECRET=…
OIDC_REQUIRED_GROUP=<object id of the group that may sign in>
OIDC_GROUP_MAP=<object id>:Web team;<object id>:DNS team
```

Enter `https://dnsmanager.example.com/login/oidc/callback/` as redirect URI at the
provider, then run `docker compose up -d`.

`OIDC_GROUP_MAP` puts people into dnsmanager groups at each sign-in. What these
groups may do is still decided here.

Keep `local` in the list and one local administrator with a strong password and a
second factor, for the day the provider is down.

All settings, and step-by-step instructions for Entra ID:
[authentication.md](../../authentication.md).

## Requiring a second factor

`LOCAL_TOTP_POLICY=required` in `.env` requires a second factor from all local
accounts. Programs that sign in with a password then stop working; switch them to
API tokens first.

## Appearance

Under **Appearance** you adapt name, logos, colours and fonts to your organisation.
**Save and activate** applies it immediately for everybody.

![Appearance](../images/en/appearance.png)

Several designs can be stored; one is active. They can also be saved as files, see
[theming.md](../../theming.md).

## Notifications

Under **Notifications** you decide who hears about what. Each channel sends to one place:
email addresses, a Matrix room, a Teams channel or a webhook. As long as there is no channel, nobody
is notified.

![Notification channels](../images/en/notifications.png)

Choose **New: Email**, **New: Matrix**, **New: Microsoft Teams** or **New: Webhook**, fill in the form and
save. Then choose **Send test**. If something is wrong, the page shows the error.

![A new email channel](../images/en/notification-email.png)

| Field | Meaning |
| --- | --- |
| **Report when** | The events this channel reports. Those that need somebody to act are ticked already |
| **Only zones of this group** | For a team's own channel: reports only on zones assigned to this group, and not on certificates |
| **Language of the messages** | English or German, for everybody in the channel |
| **Enabled** | Untick it to pause the channel. What happens in the meantime is not sent later |

Messages name the zone, the change and the people, and link to the page in dnsmanager.
**They leave dnsmanager**: whoever can read the room or the channel sees record names and
contents, also without access to the zone.

### Email

Tell dnsmanager your mail server in `.env`, then run `docker compose up -d`:

```
EMAIL_HOST=mail.example.com
EMAIL_PORT=587
EMAIL_HOST_USER=dnsmanager
EMAIL_HOST_PASSWORD=…
EMAIL_FROM=dnsmanager@example.com
```

This uses STARTTLS. For port 465 also set `EMAIL_USE_SSL=true`; for a server without
encryption set `EMAIL_USE_TLS=false`.

**Recipients** always get the message. **Also the people concerned** adds, for each event,
whoever may approve the waiting change, or whoever requested the change or scheduled the
record. The address comes from their account. If nobody but administrators can approve in a
zone, the administrators are asked.

### Matrix

1. Create an account for dnsmanager on your homeserver and invite it to the room. Accept
   the invitation with that account.
2. Get an access token for it:

   ```bash
   curl -s https://matrix.example.com/_matrix/client/v3/login -d '{
     "type": "m.login.password", "password": "…",
     "identifier": {"type": "m.id.user", "user": "dnsmanager"},
     "initial_device_display_name": "dnsmanager"}'
   ```

   The answer contains `access_token`. It stays valid until this session is signed out.
3. Enter the homeserver, the token and the room ID. In Element you find the ID in the
   room settings under **Advanced**. It starts with `!`.

The messages are not encrypted, not even in an encrypted room.

![A new Matrix channel](../images/en/notification-matrix.png)

### Microsoft Teams

1. In Teams, open the menu of the channel and choose **Workflows**.
2. Choose the template that posts to a channel when a webhook request is received, and
   finish the wizard.
3. Copy the URL it shows at the end into the field **Webhook URL**.

Treat the URL like a password: whoever has it can post to the channel. The workflow
belongs to the person who created it, so add a second owner. The old "Incoming Webhook"
connectors have been switched off by Microsoft.

![A new Teams channel](../images/en/notification-teams.png)

### Webhook

A webhook hands the messages to your own systems, for example an automation platform, a
ticket system or a script.

1. Enter the **URL** that should receive the messages. dnsmanager sends a `POST` with JSON
   to it. The URL is stored encrypted, because it often contains a token.
2. Optional: enter a **Signing key** that your receiver knows as well. dnsmanager then
   signs every request, and the receiver can tell real messages from forged ones. A key of
   the form `whsec_…` works with the libraries of [Standard Webhooks](https://www.standardwebhooks.com/).
   To stop signing later, tick **Send unsigned from now on**.
3. Save and choose **Send test**. Your receiver gets a message of type `test`.

The format of the message and how to check the signature are described in
[docs/notifications.md](../../notifications.md#webhooks). Use `https://` whenever the
receiver is outside your own network.

![A new webhook channel](../images/en/notification-webhook.png)

### When a message does not arrive

**Recent messages** lists the last ones with their state and error. If a server cannot be
reached, all messages of the channel wait, and dnsmanager tries again for about a day.
Saving the channel or a successful test ends the waiting. Wrong credentials or an unknown
room are not tried again; correct the channel and send a test. A waiting message is not sent
to somebody you have removed meanwhile. The list keeps 30 days.

## IPAM synchronisation

dnsmanager can keep the names of IP addresses the same in NetBox and in reverse
DNS. In `.env`:

```
NETBOX_ENABLED=true
NETBOX_URL=https://netbox.example.com
NETBOX_TOKEN=…
```

The token needs the rights to view and change IP addresses. After `docker compose
up -d`, tick **Synchronise with IPAM** in the settings of the reverse zones
concerned.

![IPAM synchronisation](../images/en/ipam.png)

The page shows what was synchronised and any conflicts. If a name was changed on
both sides, the newer change wins and the conflict is listed until you mark it as
seen. Addresses that do not exist in NetBox are not created there.

More: [ipam.md](../../ipam.md).
