# 8. Freigaben und Audit-Log

## Vier-Augen-Freigabe

Für wichtige Zonen lässt sich verlangen, dass eine zweite Person jede Änderung prüft.
Sie schalten das in den Einstellungen der Zone mit **Vier-Augen-Freigabe** ein. Es
gilt dann für jeden Weg: Oberfläche, API und Import.

### Eine Änderung einreichen

Arbeiten Sie wie gewohnt. Statt sofort zu gelten, wird die Änderung zu einem
Änderungsantrag. Er steht unter **Freigaben**. Brauchen Sie Ihren Antrag nicht mehr,
ziehen Sie ihn dort zurück.

### Eine Änderung prüfen

Sie brauchen die Stufe *Freigeben* oder *Zone verwalten*, und die Änderung darf nicht
Ihre eigene sein. Das gilt auch für Administratoren.

![Liste der Freigaben](../images/de/approvals.png)

1. Öffnen Sie **Freigaben** und wählen Sie **Prüfen**.
2. Vergleichen Sie **Vorher** und **Nachher**. Dort stehen die vollständigen Records
   des Namens.
3. Schreiben Sie bei Bedarf einen Kommentar und wählen Sie **Freigeben und anwenden**
   oder **Ablehnen**.

![Ein Änderungsantrag](../images/de/approval.png)

Haben sich dieselben Records seit dem Antrag geändert, lässt er sich nicht mehr
freigeben. Lehnen Sie ihn ab; die Änderung muss neu eingereicht werden. So wird keine
neuere Änderung versehentlich rückgängig gemacht.

Über der Zonenliste steht, wie viele Änderungen warten. Freigebende können auch per
E-Mail, Matrix, Teams oder Webhook davon erfahren, Antragsteller von der Entscheidung. Das richtet
ein Administrator unter [Benachrichtigungen](13-administration.md#benachrichtigungen) ein.

> **Vorsicht bei Automatisierung.** Programme, die eine sofortige Änderung erwarten,
> funktionieren in Zonen mit Freigabe nicht. Für Zertifikate mit acme.sh oder certbot gibt
> es in den Einstellungen der Zone eine
> [Ausnahme](12-acme-clients.md#3-zonen-mit-vier-augen-freigabe).

## Audit-Log

![Audit-Log](../images/de/audit.png)

Das Audit-Log zeigt, wer wann was geändert hat und auf welchem Weg: Oberfläche, API
oder Hintergrundaufgabe. Filtern Sie nach Zone und Aktion. Auch Anmeldungen und
Fehlversuche stehen darin.

Administratoren sehen alles. Alle anderen sehen ihre eigenen Aktionen und die in
Zonen, auf die sie Zugriff haben. Den technischen Grund eines Fehlers sehen nur
Administratoren, weil er interne Server nennen kann. Einträge lassen sich weder ändern
noch löschen.

Einträge behalten die Sprache der Person, die sie ausgelöst hat.
