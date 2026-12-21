# Benutzerhandbuch dnsmanager

[English version](../en/README.md)

Dieses Handbuch führt Sie vom leeren Host bis zur täglichen Arbeit mit
dnsmanager. Alle Bildschirmfotos zeigen eine Demo-Installation mit erfundenen
Namen und Adressen.

| Kapitel | Für wen | Inhalt |
| --- | --- | --- |
| [1. Installation](01-installation.md) | Betreiber | Host, Geheimnisse, erster Start, erste Anmeldung, Inbetriebnahme |
| [2. Erste Schritte](02-first-steps.md) | Alle | Anmelden, zweiter Faktor, Sprache, Orientierung |
| [3. Zonen](03-zones.md) | Alle | Zonen anlegen, einstellen, exportieren und löschen |
| [4. Records](04-records.md) | Alle | Der Record-Editor, TTL, Records mit Beginn oder Ende |
| [5. Reverse DNS](05-reverse-dns.md) | Alle | PTR-Records anhand der Adresse |
| [6. Split-Horizon](06-split-horizon.md) | Administratoren | Unterschiedliche Antworten für intern und extern |
| [7. Import und Export](07-import-export.md) | Alle | Zonendateien, Archive, Umzüge |
| [8. Freigaben und Audit-Log](08-approvals-audit.md) | Alle | Vier-Augen-Freigabe, wer hat was geändert |
| [9. Nameserver-Sets und Secondaries](09-nameservers.md) | Administratoren | Zonen auf die öffentlichen Nameserver bringen |
| [10. DNSSEC](10-dnssec.md) | Zonenverwalter | Signieren, DS-Records, Schlüsselwechsel |
| [11. Zertifikate für dnsmanager](11-certificates.md) | Administratoren | HTTPS für diese Installation |
| [12. acme.sh und certbot](12-acme-clients.md) | Serverbetreiber | Zertifikate für andere Hosts per DNS-Prüfung |
| [13. Verwaltung](13-administration.md) | Administratoren | Benutzer, Gruppen, Anmeldeanbieter, Darstellung, Benachrichtigungen, IPAM |
| [14. API](14-api.md) | Entwickler | Tokens und Beispiele |
| [15. Betrieb und Fehlersuche](15-operation.md) | Betreiber | Sicherung, Aktualisierung, Überwachung, häufige Probleme |

Das Handbuch beschreibt die Benutzung. Die [technische Referenz](../../README.md)
(nur auf Englisch) erklärt jede Einstellung und die Gründe für das Verhalten.

## Begriffe

| Begriff | Bedeutung |
| --- | --- |
| Zone | Eine Domain oder ein Teil davon, der als Einheit verwaltet wird, etwa `example.com` |
| Record | Ein Eintrag in einer Zone, etwa die Adresse von `www` |
| Apex | Der Name der Zone selbst. Geschrieben als `@` |
| TTL | Wie lange andere DNS-Server sich eine Antwort merken dürfen, in Sekunden |
| Primary | Der Nameserver, auf dem Zonen bearbeitet werden. Hier: das PowerDNS dieser Installation |
| Hidden Primary | Ein Primary, der nicht veröffentlicht ist. Nur die Secondaries sprechen mit ihm |
| Secondary | Ein Nameserver, der Zonen vom Primary kopiert und der Öffentlichkeit antwortet |
| NOTIFY | Die Nachricht, mit der der Primary den Secondaries eine Änderung meldet |
