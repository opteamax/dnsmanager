# Notifications

dnsmanager reports events by email, to a Matrix room, to a Microsoft Teams
channel or to any HTTP endpoint as a JSON webhook. DNS administrators set up the channels under *Administration →
Notifications*; the [manual](manual/en/13-administration.md#notifications) walks
through it. The mail server is configured in the
[environment](deployment.md#notifications).

## Events

| Event | Key | People concerned |
| --- | --- | --- |
| A change is waiting for approval | `approval_requested` | Everybody with *approve* or *manage* on the zone except the requester. If there is nobody, the DNS administrators |
| A change was approved | `change_approved` | Requester |
| A change was rejected, or its window had passed | `change_rejected` | Requester |
| An approved change could not be applied | `change_failed` | Requester |
| A scheduled record became active | `record_activated` | Whoever scheduled it |
| A record expired and was removed | `record_expired` | Whoever scheduled it |
| A scheduled change failed | `schedule_failed` | Whoever scheduled it |
| An automatic certificate renewal failed | `certificate_failed` | — |
| A certificate that is not renewed here is running out | `certificate_expiring` | — |

- Only email channels can include the people concerned. They need an email
  address in their account and access to the zone. Several channels that reach
  the same address send one mail.
- Scheduled records that start or end in the same run are one message, with at
  most 20 lines.
- A renewal that keeps failing is reported on each daily attempt. Issuing
  started by hand is not reported: whoever started it sees the result.
- `certificate_expiring` is sent once for each expiry date.

## Delivery

Messages are written to the database together with what they report and sent by
the worker. A change that is rolled back reports nothing, and no change fails
because of its message. One worker at a time sends for a channel, the oldest
message first; a channel that hangs does not hold up the others, nor DNS changes
and certificates.

| What fails | What happens |
| --- | --- |
| The target: no connection, no complete answer within 20 seconds (a mail server: 60), 408, 429 or 5xx, the mail server | The whole channel waits 1, 5 and 15 minutes, then an hour at a time. Messages older than a day are marked as failed |
| One message or recipient, for now: the mail server defers it, or the receiver answers 5xx to it time after time | That message is tried again after 1, 5 and 15 minutes and 1, 4, 8 and 12 hours. The others go out meanwhile |
| Refused credentials, unknown rooms and other answers in the 400 range, a rejected mail | Final |

Saving the channel or a successful test message ends the waiting. Before each
attempt the channel is checked as it is now: who was removed from the recipients
or lost access to the zone gets nothing any more.

The periodic task `notifications.queue_due` runs every minute and deletes entries
after 30 days.

If a worker dies, another one takes over the channel after five minutes. If it dies between sending and recording it, a message can arrive twice.
Matrix servers recognise the repetition; a webhook receiver can by its
`webhook-id`, which stays the same on every attempt.

## What is in a message

Zone, record or certificate name, what changed, who requested and decided it,
and a link. Error texts of PowerDNS, the CA or acme.sh are left out, because
they can contain internal addresses; the link leads to them. Values are sent as
plain text: markup, links and mentions in record contents have no effect.

Matrix tokens, Teams and webhook URLs and webhook signing keys are stored encrypted with `SECRET_KEY`,
never shown again, and left out of errors, logs and the audit log.

## Connections

- **Matrix**: `PUT /_matrix/client/v3/rooms/{room}/send/m.room.message/{txn}`
  with HTTPS. Messages are not end-to-end encrypted.
- **Teams**: an Adaptive Card posted to the webhook of a Teams workflow.
- **Webhook**: a JSON `POST` over HTTPS or HTTP, see below.
- Redirects are not followed. For a private CA set `REQUESTS_CA_BUNDLE` (Matrix,
  Teams, webhooks) or `SSL_CERT_FILE` (mail) to a bundle inside the containers.

## Webhooks

A webhook channel sends every message as `POST` with `Content-Type:
application/json`. Any answer in the 200 range counts as delivered; its body is
not read. Answer at once and do the work afterwards.

```json
{
  "type": "approval_requested",
  "timestamp": "2026-12-21T09:30:00Z",
  "data": {
    "title": "Approval needed: example.com",
    "zone": "example.com.",
    "facts": [{"label": "Change", "value": "Add www A 192.0.2.10"},
              {"label": "Requested by", "value": "alice"}],
    "lines": [],
    "url": "https://dnsmanager.example.com/approvals/17/"
  }
}
```

- `type` is the event key from the table above, or `test` for a test message.
  Route on it.
- `timestamp` is when the event happened, in UTC.
- Everything in `data` is text for people, in the language of the channel;
  `facts` labels are translated. `zone` is the canonical name with its trailing
  dot, empty for certificates. `url` is empty without `PUBLIC_URL`.
- Values are what users typed, record contents included. Escape them before
  you put them into HTML or markup.

The headers follow [Standard Webhooks](https://www.standardwebhooks.com/):

| Header | Content |
| --- | --- |
| `webhook-id` | `msg_` and a UUID. The same on every attempt of one message |
| `webhook-timestamp` | Time of this attempt, in Unix seconds |
| `webhook-signature` | Only with a signing key: `v1,` and the Base64 HMAC-SHA256 of `{webhook-id}.{webhook-timestamp}.{body}` |

A signing key of the form `whsec_<base64>` is decoded first, as the Standard
Webhooks libraries expect it; any other key is used as its UTF-8 bytes. Keys
need at least 16 bytes. Check the signature over the raw body, before parsing
it, and refuse timestamps more than a few minutes old:

```python
import base64, hashlib, hmac

def verify(body: bytes, headers, key: str) -> bool:
    secret = base64.b64decode(key.removeprefix("whsec_")) if key.startswith("whsec_") else key.encode()
    signed = f"{headers['webhook-id']}.{headers['webhook-timestamp']}.".encode() + body
    expected = base64.b64encode(hmac.new(secret, signed, hashlib.sha256).digest()).decode()
    return any(hmac.compare_digest(f"v1,{expected}", s) for s in headers["webhook-signature"].split())
```

The URL may contain a token and is treated as a secret. A receiver without TLS
should only be used inside a trusted network: the message and its signature
travel in clear text.
