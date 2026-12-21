# 9. Nameserver-Sets und Secondaries

Das PowerDNS dieser Installation ist normalerweise ein **Hidden Primary**: Hier werden
Zonen bearbeitet, die Öffentlichkeit fragt aber andere Server, die Secondaries. Diese
kopieren die Zonen von hier. Ein Nameserver-Set beschreibt, welche Secondaries das sind.
Jede Zone folgt einem Set.

## Ein Nameserver-Set anlegen

*Verwaltung → Nameserver-Sets → Neues Set.* Beim ersten Start gibt es bereits ein Set
**Default** mit den Nameservern aus der `.env`. Bearbeiten Sie dieses.

![Nameserver-Sets](../images/de/nameserver-sets.png)

![Einstellungen eines Sets](../images/de/nameserver-set.png)

| Feld | Was Sie eintragen |
| --- | --- |
| **Standard-Set** | Wird bei neuen Zonen vorausgewählt |
| **Rolle dieses Servers** | *Hidden Primary*, wenn die Öffentlichkeit diesen Server nicht fragt. *Public Primary*, wenn er selbst einer der öffentlichen Nameserver ist |
| **Öffentlicher Name dieses Servers** | Nur für einen Public Primary |
| **Primärer Server im SOA** | Bei einem Hidden Primary: der Name eines öffentlichen Nameservers |
| **Kontaktadresse im SOA** | `hostmaster.example.com.` |
| **Adressen dieses Primarys** | Die Adresse dieses Servers, von der die Secondaries Zonen holen |
| **Zonenübertragung erlauben für** | Die Adressen der Secondaries |
| **Zur Übertragung berechtigte TSIG-Schlüssel** | Freiwillig, Namen von Schlüsseln, die es in PowerDNS gibt |

Darunter stehen die Nameserver:

![Nameserver eines Sets](../images/de/nameserver-set-servers.png)

| Feld | Was Sie eintragen |
| --- | --- |
| **Hostname** | So, wie er im NS-Record stehen soll |
| **Adresse** | Seine IP-Adresse. Empfohlen, damit die Benachrichtigung nicht von der Namensauflösung abhängt |
| **Wie Zonen dorthin kommen** | Einer von drei Wegen, siehe unten |
| **Als NS-Record veröffentlichen** | Ausschalten für einen Server, der eine Kopie bekommt, aber nicht bekannt sein soll |

## Wie Zonen auf einen Secondary kommen

### PowerDNS-API: dnsmanager legt die Zone dort an

Der bequemste Weg, wenn auf dem Secondary PowerDNS läuft. Auf dem Secondary, in der
`pdns.conf`:

```
secondary=yes
allow-notify-from=203.0.113.5
api=yes
api-key=ein-langer-zufallswert
webserver=yes
webserver-address=0.0.0.0
webserver-allow-from=203.0.113.5
```

`203.0.113.5` steht für die Adresse dieser Installation. Tragen Sie im Set **API-URL**
(`http://203.0.113.11:8081`) und **API-Schlüssel** ein. **Die API hat volle Kontrolle über
diesen Nameserver.** Lassen Sie nur diesen Server zugreifen, und schützen Sie die Verbindung
mit HTTPS oder einem VPN, wenn sie Ihr Netz verlässt.

Speichern Sie und wählen Sie in der Liste der Sets **testen**. Das prüft die Verbindung.

### Autoprimary: Der Secondary legt die Zone selbst an

Für Secondaries, deren API Sie nicht öffnen möchten. Auf dem Secondary:

```
secondary=yes
autosecondary=yes
allow-notify-from=203.0.113.5
```

und einmalig, mit dem Namen des Secondarys aus den NS-Records:

```bash
pdnsutil autoprimary add 203.0.113.5 ns2.example.com
```

Der Secondary legt dann jede Zone an, die ihm gemeldet wird, sofern sein Name in den
NS-Records der Zone steht.

### Von Hand vorbereitet

Für andere Software oder einen Secondary, den jemand anderes betreibt. Jede Zone muss dort
von Hand angelegt werden, mit `203.0.113.5` als Primary. Beispiel für BIND:

```
zone "example.com" {
    type secondary;
    primaries { 203.0.113.5; };
    file "secondary/example.com";
};
```

## Die Secondaries prüfen

Öffnen Sie eine Zone und wählen Sie **Secondaries**.

![Secondaries einer Zone](../images/de/secondaries.png)

**Secondaries abfragen** fragt jeden Server über DNS und vergleicht die Seriennummer.
*Antwortet mit der Zone* heißt, dass alles in Ordnung ist.

**Secondaries vorbereiten** legt die Zone dort an, wo sie fehlt. Folgt die Kopie auf einem
über die API verwalteten Secondary noch einem anderen Primary, wird sie auf diesen
umgestellt. Das können Sie gefahrlos wiederholen.

Nach einer Änderung darf ein Secondary kurz hinterherhängen. Bleibt es dabei, siehe
[Kapitel 15](15-operation.md#ein-secondary-hat-alte-daten).

> Die Seriennummer oben auf der Seite kann etwas niedriger sein als die der Secondaries. Sie
> ist der gespeicherte Wert; PowerDNS zählt beim Antworten hoch. Maßgeblich ist der Status in
> der Tabelle.

## Ein Set später ändern

Das Speichern eines Sets ändert vorhandene Zonen nicht. Setzen Sie beim Speichern **Auf alle
Zonen mit diesem Set anwenden**, oder wählen Sie in der Liste **Auf Zonen anwenden**.
Aktualisiert werden Benachrichtigung und Übertragungsrechte, nicht die NS-Records.

**Einen öffentlichen Nameserver austauschen**, Schritt für Schritt:

1. Richten Sie den neuen Server ein und nehmen Sie ihn in das Set auf. Wenden Sie das Set auf
   alle Zonen an.
2. Wählen Sie in den Zonen **Secondaries vorbereiten** und prüfen Sie, ob er antwortet.
3. Fügen Sie in jeder Zone einen NS-Record für den neuen Server hinzu und löschen Sie den des
   alten.
4. Lassen Sie den Registrar die Nameserver umstellen.
5. Warten Sie mindestens zwei Tage. Entfernen Sie dann den alten Server aus dem Set, wenden
   Sie das Set erneut an und schalten Sie den Server ab.

Wird der alte Server über seine API verwaltet, lehnt dnsmanager das Entfernen ab, solange er
Ihre Zonen hat. Setzen Sie dann auch **Unsere Zonen auf entfernten Servern löschen**. Ab
diesem Moment antwortet der Server für keine davon mehr; tun Sie das also erst in Schritt 5.

Nehmen Sie den neuen Server wie in Schritt 1 als eigenen Eintrag auf. Tragen Sie ihn über den
alten ein, gilt das als Entfernen des alten, auch wenn der Name gleich bleibt. Ist es derselbe
Server und nur seine API zieht auf einen anderen Host um, tragen Sie zuerst die **Adresse** des
Servers ein und speichern Sie, dann ändern Sie die API-URL.

Wie Zonen auf einen Server kommen, können Sie jederzeit ändern; seine Zonen bleiben dort. Wird
er nicht mehr über seine API verwaltet, müssen Sie Zonen dort später von Hand löschen.
dnsmanager nennt sie, wenn Sie eine Zone, den Server oder das Set löschen.

Bei vielen Zonen geht Schritt 3 in einem Zug. Dabei werden die NS-Records **aller** Zonen des
Sets an das Set angeglichen; schalten Sie also vorher beim alten Server **Als NS-Record
veröffentlichen** aus. Mit dem Token eines Administrators:

```bash
curl -X POST -H "Authorization: Bearer dnsm_…" \
  "https://dnsmanager.example.com/api/v2/nameserver-sets/1/apply?update_ns_records=true"
```

Der Haken **Auch die NS-Records am Apex neu schreiben** in den Zoneneinstellungen macht
dasselbe für eine einzelne Zone, auch wenn Sie deren Set beibehalten.
