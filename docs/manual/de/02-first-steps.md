# 2. Erste Schritte

## Anmelden

Öffnen Sie die Adresse Ihrer Installation und geben Sie Benutzername und Passwort
ein.

![Anmeldeseite](../images/de/login.png)

Nutzt Ihre Organisation Single Sign-on, gibt es dafür eine weitere Schaltfläche.
Ist eine Möglichkeit ausgegraut, ist sie nicht vollständig eingerichtet; der Grund
steht daneben.

Nach zu vielen Fehlversuchen (standardmäßig 10 je Konto in 15 Minuten) werden
weitere abgelehnt, auch mit dem richtigen Passwort. Warten Sie eine Viertelstunde.

## Das Menü

| Eintrag | Was Sie dort finden |
| --- | --- |
| **Zonen** | Die Zonen, auf die Sie Zugriff haben |
| **Reverse DNS** | Namen zu IP-Adressen (PTR-Records) |
| **Freigaben** | Änderungen, die auf eine zweite Person warten |
| **Audit-Log** | Wer wann was geändert hat |
| **Verwaltung** | Benutzer, Nameserver, Zertifikate und mehr; nur für Administratoren |

Ihr Name oben rechts öffnet Ihr Konto. **Sie sehen nur Zonen, die Ihnen oder einer
Ihrer Gruppen zugewiesen sind.** Fehlt eine, bitten Sie einen Administrator um
Zugriff.

## Ihr Konto

![Ihr Konto](../images/de/profile.png)

Die Seite zeigt Ihre Gruppen und die Zonen, auf die Sie Zugriff haben. Hier richten
Sie den zweiten Faktor ein und verwalten [API-Tokens](14-api.md).

Das Passwort eines lokalen Kontos ändert ein Administrator. Bei Single Sign-on
ändern Sie es bei Ihrem Anbieter.

## Zweiten Faktor einrichten

Mit einem zweiten Faktor genügt das Passwort allein nicht mehr. Jede
Authenticator-App funktioniert, zum Beispiel Aegis, 2FAS, Google Authenticator oder
ein Passwortmanager.

1. Öffnen Sie Ihr Konto und wählen Sie **Authenticator-App einrichten**.
2. Scannen Sie den QR-Code mit der App oder tippen Sie das Geheimnis darunter ab.
3. Geben Sie die sechs Ziffern aus der App ein und wählen Sie **Aktivieren**.

![Zweiten Faktor einrichten](../images/de/2fa-setup.png)

Ab jetzt werden Sie nach dem Passwort nach einem Code gefragt. Jeder Code gilt
einmal. Auch dort, wo Sie bereits angemeldet sind, wird ein Code verlangt.

**Neues Gerät?** Klicken Sie oben rechts auf Ihren Namen und dann auf **Ersetzen**. Sie
brauchen dann neben dem Code aus der neuen App auch einen aus der alten.

Eine Installation kann den zweiten Faktor vorschreiben. Dann kommen Sie gleich nach
der Anmeldung auf diese Seite und ohne ihn nicht weiter.

**Gerät verloren?** Ein Administrator kann den zweiten Faktor zurücksetzen, siehe
[Kapitel 13](13-administration.md#zweiten-faktor-zurücksetzen).

> Programme, die sich mit Ihrem Passwort anmelden, funktionieren nicht mehr, sobald
> das Konto einen zweiten Faktor hat. Verwenden Sie stattdessen ein
> [API-Token](14-api.md#ein-token-erstellen).

## Sprache

Die Oberfläche gibt es auf Deutsch und Englisch. Sie richtet sich nach der Sprache
Ihres Browsers. Ein Administrator kann in Ihrem Konto eine feste Sprache
einstellen; diese hat dann Vorrang.
