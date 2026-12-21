# 14. API

Zones, records, DNSSEC, approvals, imports and certificates can also be managed by
program, with the same rights and the same audit log. Accounts, notifications,
branding and the audit log itself are available in the interface only. The complete list of calls, with a form to try them, is at
`https://dnsmanager.example.com/api/v2/docs`.

![API documentation](../images/en/api-docs.png)

## Creating a token

1. Open your account at the top right and choose **Manage tokens**.
2. Enter a **name** that says what the token is for.
3. Enter an end date, if possible, and tick **Read only** for programs that only
   query.
4. Choose **Create token** and copy the value. It is shown only this once.

![API tokens](../images/en/tokens.png)

A token can do what your account can. For automation, use a separate account with
access to only the zones concerned. **Revoke** makes a token invalid at once.

## Examples

```bash
API=https://dnsmanager.example.com/api/v2
AUTH="Authorization: Bearer dnsm_…"
JSON="Content-Type: application/json"
```

**List zones.** You need the `id` for everything else:

```bash
curl -H "$AUTH" "$API/zones"
```

**Show the records of a zone**, here only the TXT records of zone 3:

```bash
curl -H "$AUTH" "$API/zones/3/records?type=TXT"
```

**Add a record:**

```bash
curl -X POST -H "$AUTH" -H "$JSON" "$API/zones/3/records" \
  -d '{"name": "www", "type": "A", "content": "192.0.2.10", "ttl": 3600}'
```

**Add a record that disappears after two hours:**

```bash
curl -X POST -H "$AUTH" -H "$JSON" "$API/zones/3/records" \
  -d '{"name": "test", "type": "A", "content": "192.0.2.99", "valid_for": "2h"}'
```

**Delete a record.** Its `id` is in the list of records:

```bash
curl -X DELETE -H "$AUTH" "$API/zones/3/records/RECORD_ID"
```

**Set a PTR record:**

```bash
curl -X POST -H "$AUTH" -H "$JSON" "$API/ptr" \
  -d '{"address": "192.0.2.10", "hostname": "www.example.com"}'
```

## Reading the answers

| Answer | Meaning |
| --- | --- |
| `"applied": true` | Written |
| `"applied": false` with `change_request_id` | Waits for [approval](08-approvals-audit.md) |
| `"applied": false` with `"scheduled": true` | Will be written at the planned time |

Always check `applied`: the status code alone does not tell you whether the change
is live.

| Status | Meaning |
| --- | --- |
| 400, 422 | Invalid input; the reason is in `detail` |
| 401 | Token missing, wrong, expired or revoked |
| 403 | Not allowed |
| 404 | Does not exist, or you have no access to it |
| 409 | Conflict, for example the record exists already |
| 502 | PowerDNS cannot be reached |

The API in detail: [api.md](../../api.md).
