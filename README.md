# TLS Inspector

Website auf Deutsch und Englisch mit Windows-2000-Look: Allgemein, Zertifikatskette und Verbindung. Echte serverseitige TLS-Prüfung, keine Beispieldaten.

## Start

Voraussetzungen: Node.js ≥ 22 und `openssl` im PATH. Keine npm-Laufzeitabhängigkeiten; Playwright wird nur für Browser-Tests verwendet.

```sh
cd ~/Desktop/tls-inspector
npm start
```

Öffnen: http://127.0.0.1:3000. Tests: `npm test`. Anderer Port über `PORT`, Bind-Adresse über `HOST`.

Browser-Tests: `npm ci`, `npx playwright install chromium`, `npm run test:browser`. Die deterministischen UI-Tests prüfen Deutsch/Englisch bei 320, 390, 768 und 1280 Pixeln, horizontalen Überlauf, Zertifikatsauswahl, Sprachwechsel, Export, Hilfe und Reset. Sie starten einen separaten Server auf einem freien Port. Optional speichert `UI_SCREENSHOTS=/pfad` Screenshots aller Tabs. Die Zertifikatsdaten werden nur in diesen Tests simuliert, nicht in der Anwendung.

## Funktionen

- Domainnamen mit optionalem Port (1–65535) als Eingabe, z. B. `tls-v1-1.badssl.com:1011`. Standard ist Port 443. Eingefügte HTTP-/HTTPS-URLs werden sofort auf Hostname und expliziten Port reduziert; Pfad, Query und Fragment werden ignoriert. Ohne expliziten Port gilt auch bei HTTP-URLs 443. Zugangsdaten und IP-Literale werden nicht automatisch übernommen. Die API akzeptiert `domain:port`, keine URLs; es werden ausschließlich TLS-Handshakes gesendet.
- TLS-Handshake mit SNI und Hostnamenprüfung, lokale Vertrauensprüfung, Laufzeit und Resttage
- Zertifikatskette, Subject, Issuer, SANs, Seriennummer, Signatur- und Schlüsselalgorithmus
- SHA-256/-512/-1-Fingerabdrücke, Key Usage, vollständige OpenSSL-Erweiterungen und PEM-Export
- DV/OV/EV anhand der standardisierten CA/Browser-Forum-Policy-OIDs; sonst ausdrücklich „Unbekannt“ (auch für nicht zugeordnete herstellerspezifische EV-Policies)
- Einheitliche Validierungs-Badges in Ergebnis, Richtliniendetails und Hilfe: DV blau, OV petrol, EV dunkelorange; unbekannt/nicht anwendbar neutral grau. Die Textlabels bleiben immer sichtbar; Farben kennzeichnen den Typ, keine Sicherheitsbewertung.
- TLS-Version, Cipher, ALPN, temporärer Schlüssel und Zieladresse
- Tastaturbedienbare Tabs, responsive Darstellung, Lade- und Fehlerzustände
- Kompakte Desktop-Übersicht mit Identitäts-, Laufzeit- und Validierungskarten sowie separaten Prüfstatus-Anzeigen. Details sind nach Identität, Kryptografie, Richtlinien, Fingerabdrücken und Originalzertifikat gegliedert und gezielt aufklappbar. Alle technischen Originalwerte bleiben erhalten.
- Der Tab „Zertifikatskette“ vereint Auswahl und vollständige Zertifikatsdetails mit Name, Rolle und Position. Auf dem Desktop steht die Liste links neben den Details, mobil darüber. Zunächst ist das Serverzertifikat ausgewählt. Problemhinweise sind direkt in der Liste sichtbar; Links aus der Übersicht wählen das betroffene Zertifikat aus. Ein CA-Zertifikat wird nicht allein aufgrund seiner Position als Root bezeichnet.
- Zertifikatsprobleme werden konkret zugeordnet: Laufzeit, Domainabgleich am Serverzertifikat, Signaturprüfung gegenüber dem angezeigten Aussteller und CA-Kennzeichnung. Bei einem vom TLS-Stack gemeldeten selbstsignierten, nicht vertrauten Root wird genau dieser Eintrag markiert — nicht pauschal die gesamte Kette. Übersicht, Ketteneintrag und Details nennen die betroffenen Zertifikate. Selbstsignierte vertrauenswürdige Roots werden nicht als Fehler gewertet.
- Der Verbindungs-Tab trennt TLS-/ALPN-Kennzahlen, Zieladresse und Kryptografie. Mobile: randfüllendes Fenster, kompakter Kopfbereich nach der Prüfung, kurze Tab-Beschriftungen, größere Touch-Ziele und umbrechende technische Werte statt gequetschter Desktop-Tabellen.
- Schriftgrößen, Abstände und Layoutmaße verwenden `rem` statt CSS-Zoom. Ab 900 Pixeln erhöht eine gemeinsame Basisgröße die Darstellung um 15 %. Die prozentuale Basis berücksichtigt die Browser-Schriftgrößeneinstellung; feine Win2000-Rahmen bleiben 1–2 Pixel breit.
- Funktionale Menüs: Datei (PEM-Export des ausgewählten Zertifikats, Zurücksetzen), Ansicht (Tabs), Hilfe (Prüfumfang und DV/OV/EV). Ohne Prüfergebnis sind Export und Ansichtsaktionen deaktiviert. Native Menü-Disclosures und modale Hilfedialoge unterstützen Tastaturbedienung und Escape.

## Übersetzungen / Internationalisierung

- Sprachwahl in der Menüleiste; Präferenz in `localStorage` unter `tls-inspector.locale`. Ohne gespeicherte Präferenz wird `navigator.languages` ausgewertet, einschließlich regionaler Tags (z. B. `de-AT`). Nicht unterstützte Sprachen fallen auf Englisch zurück. Blockierter Browser-Speicher beeinträchtigt die Sprachwahl nicht.
- Texte stehen in `public/locales/de.js` und `public/locales/en.js`, mit stabilen Schlüsseln und benannten Platzhaltern. `public/i18n.js` enthält Registrierung, Fallback und `Intl.PluralRules`. Datums-, Zeit- und Pluralformatierung erfolgt mit `Intl`.
- Neue Sprache: eine Locale-Datei mit denselben Schlüsseln anlegen, in `public/i18n.js` importieren und in `locales` mit eigenem Sprachnamen und Format-Locale registrieren. Dropdown und erlaubte statische Server-Routen werden daraus automatisch erzeugt. `npm test` prüft Schlüssel und Platzhalter aller registrierten Sprachen.
- Statische HTML-Texte nutzen `data-i18n`, zugängliche Labels `data-i18n-aria-label`. Übersetzungen sind reiner Text, kein HTML; dynamische Werte werden beim HTML-Rendering escaped. Sprachwechsel erhält Ergebnis, Domain, aktiven Tab, ausgewähltes Zertifikat und aufgeklappte Detailgruppen, ohne erneute TLS-Anfrage.
- API-Daten sind sprachneutral: Fehler als `{ "error": { "code": "INVALID_DOMAIN" } }`, Validierungstypen `DV`, `OV`, `EV`, `UNKNOWN`, `NA`, fehlende Werte `null`. Einschränkungen werden als stabile Schlüssel geliefert. Subject, Issuer, OIDs, OpenSSL-Ausgabe und technische TLS-Fehler bleiben originalgetreu und werden nicht übersetzt. Dies ersetzt das ursprüngliche API-Format mit deutschen Beschreibungstexten.

## Grenzen und Betrieb

Öffentliche IPv4- und IPv6-Domains auf einem frei wählbaren Port (Standard 443). A- und AAAA-Einträge werden parallel aufgelöst, geprüft und für den TLS-Verbindungsaufbau festgesetzt (Schutz vor DNS-Rebinding). Node.js verwendet Happy Eyeballs mit einem Familien-Fallback nach 250 ms und einem Gesamt-Verbindungslimit von 8 Sekunden. Fehlt eine Adressfamilie, kann die andere verwendet werden. Es wird ein erreichbarer Verbindungsweg geprüft, nicht jedes IPv4-/IPv6-Ziel separat; unterschiedliche Zertifikate pro Ziel werden daher nicht vollständig erfasst. Die verwendete Adresse und Familie stehen im Verbindungs-Tab und in `connection.address` / `connection.family`.

Es wird mindestens TLS 1.2 verlangt. Bei einem fehlgeschlagenen Handshake zeigt „Verbindung“ bekannte Endpunktdaten und die Fehlerursache; nicht ausgehandelte Werte bleiben nicht verfügbar. Beliebige Zielports erhöhen das Missbrauchsrisiko als Portscanner: Bei öffentlichem Betrieb zusätzlich Port-Allowlist/Egress-Regeln und strenge Zugriffslimits vorsehen.

Sobald ein zurückgegebener A-/AAAA-Eintrag privat oder reserviert ist, bleibt die Domain gesperrt — auch bei gemischten öffentlichen/privaten Antworten. IPv6 erlaubt konservativ reguläres Global Unicast (`2000::/3`) ohne spezielle Protokoll-, Dokumentations- und 6to4-Bereiche. Loopback, ULA, Link-Local, Multicast, IPv4-Mapped-Adressen und NAT64/Übergangsadressen werden nicht zugelassen. Dual-Stack hebt den Schutz für Split-DNS-/LAN-Ziele nicht auf. Keine OCSP-/CRL-Sperrprüfung, kein CT-Check und kein vollständiger TLS-Sicherheitsscan. Vertrauen entspricht dem lokalen Node.js-Truststore, nicht zwingend jedem Browser. Keine Aussage zur Seriosität einer Website.

Die Verbindung wird auch bei einem ungültigen Zertifikat aufgebaut, damit die Details sichtbar bleiben. Vertrauens-, Namens- und Laufzeitfehler werden separat ausgewiesen. Es werden keine HTTP-Inhalte vom Ziel abgerufen.

Ein abgelaufenes Zertifikat ist ein Prüfergebnis mit Warnung, kein fehlgeschlagener Request. Netzwerkabbrüche, abgelehnte Verbindungen, nicht erreichbare Ziele und TLS-Handshake-Fehler haben eigene übersetzte Fehlermeldungen. Bei einem Verbindungsabbruch liegen möglicherweise keine Zertifikatsdaten vor; eine erneute Prüfung kann erfolgreich sein.

Die API liefert pro Zertifikat `issues` und `selfSigned` sowie `diagnostics.authorization` mit Fehlercode, zugeordneten Zertifikatsindizes und technischem TLS-Code. Ein fehlender Aussteller oder nicht eindeutig lokalisierbarer Vertrauensfehler wird ausdrücklich als Kettenproblem mit leerer Indexliste ausgegeben. Die ergänzenden Einzelprüfungen ersetzen keine vollständige PKIX-Pfadvalidierung; das Vertrauensurteil bleibt das des TLS-Stacks. „Kein zugeordnetes Problem“ ist keine eigenständige Vertrauensbestätigung.

Für öffentlichen Betrieb: HTTPS-Reverse-Proxy, Authentifizierung/Rate-Limits am Proxy und Egress-Firewall vorsehen. Das eingebaute Limit (20 Prüfungen/Minute pro direkter Client-IP, 8 parallel) ist kein Ersatz für einen Produktionsschutz. Hinter einem Proxy wird dessen IP verwendet; Forwarded-Header werden bewusst nicht vertraut. Domainnamen stehen in der API-URL und können in Proxy-Logs erscheinen.
