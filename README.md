# TLS Inspector

Deutschsprachige Website mit Windows-2000-Look: Allgemein, Details, Zertifizierungspfad und Verbindung. Echte serverseitige TLS-Prüfung, keine Beispieldaten.

## Start

Voraussetzungen: Node.js ≥ 22 und `openssl` im PATH. Keine npm-Abhängigkeiten.

```sh
cd /tmp/opencode/tls-inspector
npm start
```

Öffnen: http://127.0.0.1:3000. Tests: `npm test`. Anderer Port über `PORT`, Bind-Adresse über `HOST`.

## Funktionen

- TLS-Handshake mit SNI und Hostnamenprüfung, lokale Vertrauensprüfung, Laufzeit und Resttage
- Zertifikatskette, Subject, Issuer, SANs, Seriennummer, Signatur- und Schlüsselalgorithmus
- SHA-256/-512/-1-Fingerabdrücke, Key Usage, vollständige OpenSSL-Erweiterungen und PEM-Export
- DV/OV/EV anhand der standardisierten CA/Browser-Forum-Policy-OIDs; sonst ausdrücklich „Unbekannt“ (auch für nicht zugeordnete herstellerspezifische EV-Policies)
- TLS-Version, Cipher, ALPN, temporärer Schlüssel und Zieladresse
- Tastaturbedienbare Tabs, responsive Darstellung, Lade- und Fehlerzustände

## Grenzen und Betrieb

Nur öffentliche IPv4-Domains auf Port 443. DNS-Adressen werden geprüft und die gewählte IP für den Verbindungsaufbau festgesetzt (Schutz vor DNS-Rebinding). Private/reservierte Ziele sind gesperrt. Keine OCSP-/CRL-Sperrprüfung, kein CT-Check und kein vollständiger TLS-Sicherheitsscan. Vertrauen entspricht dem lokalen Node.js-Truststore, nicht zwingend jedem Browser. Keine Aussage zur Seriosität einer Website.

Die Verbindung wird auch bei einem ungültigen Zertifikat aufgebaut, damit die Details sichtbar bleiben. Vertrauens-, Namens- und Laufzeitfehler werden separat ausgewiesen. Es werden keine HTTP-Inhalte vom Ziel abgerufen.

Für öffentlichen Betrieb: HTTPS-Reverse-Proxy, Authentifizierung/Rate-Limits am Proxy und Egress-Firewall vorsehen. Das eingebaute Limit (20 Prüfungen/Minute pro direkter Client-IP, 8 parallel) ist kein Ersatz für einen Produktionsschutz. Hinter einem Proxy wird dessen IP verwendet; Forwarded-Header werden bewusst nicht vertraut. Domainnamen stehen in der API-URL und können in Proxy-Logs erscheinen.
