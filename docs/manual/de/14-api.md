# 14. API

Zonen, Records, DNSSEC, Freigaben, Importe und Zertifikate lassen sich auch per Programm
verwalten, mit denselben Rechten und demselben Audit-Log. Konten, Benachrichtigungen, das
Erscheinungsbild und das Audit-Log selbst gibt es nur in der Oberfläche. Die vollständige Liste der Aufrufe, mit Formular zum Ausprobieren, finden Sie unter
`https://dnsmanager.example.com/api/v2/docs` (auf Englisch).

![API-Dokumentation](../images/de/api-docs.png)

## Ein Token erstellen

1. Öffnen Sie oben rechts Ihr Konto und wählen Sie **Tokens verwalten**.
2. Geben Sie einen **Namen** ein, der sagt, wofür das Token ist.
3. Setzen Sie nach Möglichkeit ein Ablaufdatum, und **Nur lesen** bei Programmen, die nur
   abfragen.
4. Wählen Sie **Token erstellen** und kopieren Sie den Wert. Er wird nur dieses eine Mal
   angezeigt.

![API-Tokens](../images/de/tokens.png)

Ein Token darf, was Ihr Konto darf. Verwenden Sie für Automatisierung ein eigenes Konto, das nur
auf die betreffenden Zonen Zugriff hat. **Widerrufen** macht ein Token sofort ungültig.

## Beispiele

```bash
API=https://dnsmanager.example.com/api/v2
AUTH="Authorization: Bearer dnsm_…"
JSON="Content-Type: application/json"
```

**Zonen auflisten.** Die `id` brauchen Sie für alles Weitere:

```bash
curl -H "$AUTH" "$API/zones"
```

**Records einer Zone anzeigen**, hier nur die TXT-Records der Zone 3:

```bash
curl -H "$AUTH" "$API/zones/3/records?type=TXT"
```

**Einen Record hinzufügen:**

```bash
curl -X POST -H "$AUTH" -H "$JSON" "$API/zones/3/records" \
  -d '{"name": "www", "type": "A", "content": "192.0.2.10", "ttl": 3600}'
```

**Einen Record hinzufügen, der nach zwei Stunden verschwindet:**

```bash
curl -X POST -H "$AUTH" -H "$JSON" "$API/zones/3/records" \
  -d '{"name": "test", "type": "A", "content": "192.0.2.99", "valid_for": "2h"}'
```

**Einen Record löschen.** Seine `id` steht in der Liste der Records:

```bash
curl -X DELETE -H "$AUTH" "$API/zones/3/records/RECORD_ID"
```

**Einen PTR-Record setzen:**

```bash
curl -X POST -H "$AUTH" -H "$JSON" "$API/ptr" \
  -d '{"address": "192.0.2.10", "hostname": "www.example.com"}'
```

## Die Antworten lesen

| Antwort | Bedeutung |
| --- | --- |
| `"applied": true` | Geschrieben |
| `"applied": false` mit `change_request_id` | Wartet auf [Freigabe](08-approvals-audit.md) |
| `"applied": false` mit `"scheduled": true` | Wird zum geplanten Zeitpunkt geschrieben |

Prüfen Sie immer `applied`: Der Statuscode allein sagt nicht, ob die Änderung gilt.

| Status | Bedeutung |
| --- | --- |
| 400, 422 | Ungültige Eingabe; der Grund steht in `detail` |
| 401 | Token fehlt, ist falsch, abgelaufen oder widerrufen |
| 403 | Nicht erlaubt |
| 404 | Gibt es nicht, oder Sie haben keinen Zugriff |
| 409 | Konflikt, zum Beispiel gibt es den Record schon |
| 502 | PowerDNS ist nicht erreichbar |

Die API im Einzelnen: [api.md](../../api.md).
