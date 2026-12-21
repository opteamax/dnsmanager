# 10. DNSSEC

DNSSEC schützt eine Zone vor gefälschten Antworten. Es braucht immer zwei Schritte: die Zone
hier signieren und ihren Fingerabdruck (den DS-Record) beim Registrar eintragen. Ohne den
zweiten Schritt ist nichts geschützt, es kann aber auch nichts ausfallen.

Alles auf dieser Seite setzt die Stufe *Zone verwalten* voraus.

> Signieren Sie keine Zone mit [Split-Horizon](06-split-horizon.md)-Records, wenn Secondaries
> für sie antworten. Die Split-Namen hätten dort keine Antwort.

## Einschalten

### 1. Signieren

Öffnen Sie die Zone und wählen Sie **DNSSEC**. Die Vorgaben passen fast immer. Wählen Sie
**Zone signieren**.

![Eine Zone signieren](../images/de/dnssec-off.png)

| Auswahl | Wann Sie sie ändern |
| --- | --- |
| **Algorithmus** | RSA nur, wenn Ihre Registry darauf besteht |
| **Schlüsselaufteilung** | Getrennte Schlüssel nur, wenn Sie den Signaturschlüssel regelmäßig ohne Registrar wechseln wollen |
| **NSEC3 verwenden** | Wenn sich nicht leicht alle Namen der Zone auflisten lassen sollen |

### 2. Auf die Secondaries warten

Prüfen Sie unter **Secondaries**, ob alle den neuen Stand haben. Wird der DS-Record vorher
veröffentlicht, fällt die Domain für einen Teil des Internets aus.

### 3. Den DS-Record beim Registrar eintragen

![DNSSEC-Seite einer signierten Zone](../images/de/dnssec.png)

Unter **Delegation (DS-Records)** stehen die Werte: Schlüsselkennung, Algorithmus, Digest-Typ
und Digest.

```
48558 13 2 c412c43e868f2f0d…
```

Tragen Sie den mit Digest-Typ 2 (SHA-256) bei Ihrem Registrar ein. Viele haben dafür ein
Formular mit diesen vier Feldern.

### 4. Prüfen und festhalten

Fragen Sie nach einiger Zeit einen öffentlichen DNS-Server:

```bash
dig DS example.com +short @9.9.9.9
dig example.com +dnssec @9.9.9.9 | grep flags
```

Der erste Befehl zeigt Ihren DS-Record, der zweite enthält `ad` (geprüft). Haken Sie dann auf
der DNSSEC-Seite die veröffentlichten Records an, tragen Sie den Registrar ein und wählen Sie
**Delegationsstatus festhalten**. So kann dnsmanager Sie vor einem gefährlichen Schritt warnen.

## Einen Schlüssel wechseln

Ein Schlüssel wird schrittweise ersetzt, mit Wartezeiten dazwischen. Die Seite führt Sie:

1. Wählen Sie unter **Schlüsselwechsel** den Schlüssel und dann **Schlüsselwechsel starten**.
2. Wenn die Seite dazu auffordert, tragen Sie beim Registrar den **neuen DS** ein und entfernen
   den alten.
3. Zeigt `dig DS` nur noch den neuen, bestätigen Sie das auf der Seite.
4. Gehen Sie nach der Wartezeit die übrigen Schritte. Am Ende wird der alte Schlüssel gelöscht.

Kommen Sie wieder, wenn die Seite den nächsten Schritt anbietet. **Trotzdem fortfahren**
überspringt die Wartezeit. Nutzen Sie es nur, wenn sich sicher niemand mehr die alten Werte
gemerkt hat.

Bei getrennten Schlüsseln braucht der Wechsel des *Zone Signing Key* keinen Schritt beim
Registrar.

## Ausschalten

**In dieser Reihenfolge, sonst fällt die Domain aus:**

1. Lassen Sie den DS-Record beim Registrar entfernen.
2. Warten Sie, bis `dig DS example.com +short @9.9.9.9` nichts mehr zeigt, und danach noch
   mindestens 48 Stunden.
3. Entfernen Sie auf der DNSSEC-Seite die Haken bei den DS-Records und speichern Sie mit
   **Delegationsstatus festhalten**.
4. Wählen Sie **Signierung entfernen**.

dnsmanager lehnt das nach dem Festhalten, dass der DS weg ist, noch 48 Stunden lang ab, denn
es weiß nicht, seit wann er weg ist. Haben Sie bereits gewartet, kann ein DNS-Administrator
**Ohne Wartezeit entfernen** wählen.

Mehr dazu: [dnssec.md](../../dnssec.md).
