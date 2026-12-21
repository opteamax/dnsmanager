# 6. Split-Horizon

Mit Split-Horizon hat ein Name unterschiedliche Antworten: Clients in Ihrem eigenen
Netz bekommen die interne Adresse, alle anderen die öffentliche.

## Vorbereiten

Ein Administrator muss einmal je Installation und einmal je Zone:

1. in der `.env` `PDNS_ENABLE_LUA_RECORDS=yes` setzen und `docker compose up -d`
   ausführen;
2. in den [Einstellungen der Zone](03-zones.md#zoneneinstellungen) **LUA-Records
   erlauben** setzen.

Beides ist nötig, weil ein Ausdruck im Nameserver die Antworten berechnet. Aus
demselben Grund können nur Administratoren Split-Records bearbeiten.

**Auch die Secondaries müssen das können.** Sie berechnen die Antwort selbst, jeder
muss also ein PowerDNS mit `enable-lua-records=yes` sein. Andere Nameserver-Software
kann diese Records nicht ausliefern.

**Auf Secondaries verträgt es sich nicht mit DNSSEC.** Sie erhalten eine signierte
Zone mit fertigen Signaturen und können keine eigene Antwort berechnen und
signieren. Der Name hat dort dann keine Antwort. In einer signierten Zone
funktionieren Split-Records nur, wenn dieser Server selbst der Öffentlichkeit
antwortet (*Public Primary*). Legen Sie die Namen sonst in eine eigene, nicht
signierte Zone, zum Beispiel `int.example.com`.

## Einen Split-Record anlegen

1. Öffnen Sie die Zone und wählen Sie **Split-Horizon → Neuer Split-Record**.
2. Geben Sie den Namen ein und wählen Sie den Typ: A, AAAA, CNAME oder TXT.
3. Tragen Sie mindestens eine Regel ein: die **Client-Netze**, eines pro Zeile, und
   was **sie erhalten**.
4. Tragen Sie die **Antwort für alle anderen** ein. Sie ist Pflicht.
5. Wählen Sie **Speichern**.

![Neuer Split-Record](../images/de/split-new.png)

Die Regeln werden von oben nach unten geprüft; der erste Treffer gewinnt. Setzen Sie
das kleinere Netz über das größere, das es enthält.

![Split-Records einer Zone](../images/de/split.png)

Hat der Name schon gewöhnliche Records, nehmen Sie diese in die Antwort für alle
anderen auf. Sonst wird das Speichern abgelehnt, damit keiner verloren geht.

## Worauf Sie achten sollten

- **Es zählt die Adresse des Resolvers**, nicht die des Geräts. Für die interne
  Antwort müssen die Clients Ihren internen DNS-Server benutzen. Wer im Büro einen
  öffentlichen DNS-Server verwendet, bekommt die öffentliche Antwort.
- Stehen die Clients hinter NAT, sieht der Nameserver die übersetzte Adresse. Diese
  gehört in die Regel.
- **Halten Sie die TTL kurz**; 60 ist voreingestellt. Ein Gerät, das von innen nach
  außen wechselt, behält die alte Antwort so lange.

## Prüfen

Fragen Sie einen Nameserver direkt, einmal von innen und einmal von außen:

```bash
dig @ns1.example.com intranet.example.com A +short
```

Kommt gar keine Antwort, fehlt auf dem Secondary die Einstellung
`enable-lua-records=yes`, oder die Zone ist signiert (siehe oben).
