# 5. Reverse DNS

Reverse DNS gibt einer IP-Adresse einen Namen (PTR-Record). Vor allem Mailserver
prüfen ihn. In dnsmanager arbeiten Sie mit der Adresse selbst; die Schreibweise mit
`in-addr.arpa` müssen Sie nicht kennen.

## Einen PTR-Record setzen

1. Öffnen Sie **Reverse DNS**.
2. Geben Sie die **IP-Adresse** (IPv4 oder IPv6) und den **Hostnamen** ein.
3. Wählen Sie **PTR setzen**.

![Reverse DNS](../images/de/reverse.png)

Die richtige Reverse-Zone wird von selbst gefunden. Hat die Adresse schon einen
Namen, ersetzt ihn der neue.

## Der passende Vorwärts-Record

Empfänger vertrauen einem PTR nur, wenn der Name wieder zur selben Adresse führt.
dnsmanager kümmert sich darum:

| Lage | Was geschieht |
| --- | --- |
| Der Name liegt in einer Zone hier, der Record fehlt | Er wird angelegt (wenn **Passenden Vorwärts-Record anlegen** gesetzt ist) |
| Ebenso, aber diese Zone verlangt eine Freigabe | Der Vorwärts-Record wartet auf Freigabe; der PTR ist schon gesetzt |
| Der Name liegt in einer Zone hier, die Sie nicht bearbeiten dürfen | Der PTR wird abgelehnt, außer der Name führt bereits zur Adresse |
| Der Name wird anderswo verwaltet und führt zur Adresse | Angenommen |
| Der Name wird anderswo verwaltet und führt nicht zur Adresse | Der PTR wird abgelehnt: Lassen Sie den Namen zuerst dort anlegen |

**Prüfung des Vorwärts-Records überspringen** ist für Namen gedacht, die erst später
veröffentlicht werden.

## Alle Adressen einer Zone

Klicken Sie auf eine Reverse-Zone, um ihre Adressen zu sehen, zu ändern oder zu
entfernen.

![Eine Reverse-Zone](../images/de/reverse-zone.png)

**Alle Records** führt zur gewöhnlichen Ansicht, zum Beispiel für NS-Records.

## Eine Reverse-Zone anlegen

Ein Administrator legt sie wie jede andere Zone an ([Kapitel 3](03-zones.md)):

| Netz | Zonenname |
| --- | --- |
| `192.0.2.0/24` | `2.0.192.in-addr.arpa` |
| `2001:db8::/32` | `8.b.d.0.1.0.0.2.ip6.arpa` |
| `192.0.2.0/25`, vom Provider delegiert | `0/25.2.0.192.in-addr.arpa` oder die Schreibweise des Providers |

Ihr Provider muss die Reverse-Zone an Ihre Nameserver delegieren.

## Zusammen mit NetBox

Ist NetBox angebunden und für die Zone **Mit dem IPAM synchronisieren** gesetzt,
bleiben die Namen in beiden Systemen gleich: Eine Änderung hier erscheint in NetBox
und umgekehrt. Siehe [Kapitel 13](13-administration.md#ipam-synchronisation).
