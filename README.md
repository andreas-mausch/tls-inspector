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

- Die Statuszeile zeigt nach Abschluss die serverseitige Prüfdauer in gerundeten Millisekunden, auch bei API-Fehlern. Gemessen wird mit einer monotonen Uhr vom Beginn der Eingabevalidierung bis zum Ergebnis einschließlich DNS, TLS und Zertifikatsauswertung; Browser-Netzwerkzeit und Antwortübertragung gehören nicht dazu. Abgewiesene Anfragen am Rate-/Parallelitätslimit und reine Browser-Netzwerkfehler haben keine Prüfdauer.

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
- Funktionale Menüs: Datei (PEM-Export des ausgewählten Zertifikats oder der vom TLS-Stack gelieferten Kette, Zurücksetzen), Ansicht (Tabs), Hilfe (Prüfumfang und DV/OV/EV). Der Kettenexport enthält alle Zertifikate mit `source: 'tls'` in ihrer ursprünglichen Reihenfolge in einer PEM-Datei, keine eigenen lokalen Ergänzungen. „TLS-Stack“ bezeichnet hier Node.js/OpenSSL; diese Kette ist nicht garantiert identisch mit den ausschließlich vom Server gesendeten Zertifikaten. Ohne verfügbare Zertifikate sind die jeweiligen Exporte deaktiviert. Native Menü-Disclosures und modale Hilfedialoge unterstützen Tastaturbedienung und Escape.

## Übersetzungen / Internationalisierung

- Sprachwahl in der Menüleiste; Präferenz in `localStorage` unter `tls-inspector.locale`. Ohne gespeicherte Präferenz wird `navigator.languages` ausgewertet, einschließlich regionaler Tags (z. B. `de-AT`). Nicht unterstützte Sprachen fallen auf Englisch zurück. Blockierter Browser-Speicher beeinträchtigt die Sprachwahl nicht.
- Texte stehen in `public/locales/de.js` und `public/locales/en.js`, mit stabilen Schlüsseln und benannten Platzhaltern. `public/i18n.js` enthält Registrierung, Fallback und `Intl.PluralRules`. Datums-, Zeit- und Pluralformatierung erfolgt mit `Intl`.
- Neue Sprache: eine Locale-Datei mit denselben Schlüsseln anlegen, in `public/i18n.js` importieren und in `locales` mit eigenem Sprachnamen und Format-Locale registrieren. Dropdown und erlaubte statische Server-Routen werden daraus automatisch erzeugt. `npm test` prüft Schlüssel und Platzhalter aller registrierten Sprachen.
- Statische HTML-Texte nutzen `data-i18n`, zugängliche Labels `data-i18n-aria-label`. Übersetzungen sind reiner Text, kein HTML; dynamische Werte werden beim HTML-Rendering escaped. Sprachwechsel erhält Ergebnis, Domain, aktiven Tab, ausgewähltes Zertifikat und aufgeklappte Detailgruppen, ohne erneute TLS-Anfrage.
- API-Daten sind sprachneutral: Fehler als `{ "error": { "code": "INVALID_DOMAIN" } }`, Validierungstypen `DV`, `OV`, `EV`, `UNKNOWN`, `NA`, fehlende Werte `null`. Einschränkungen werden als stabile Schlüssel geliefert. Subject, Issuer, OIDs, OpenSSL-Ausgabe und technische TLS-Fehler bleiben originalgetreu und werden nicht übersetzt. Dies ersetzt das ursprüngliche API-Format mit deutschen Beschreibungstexten.

## Grenzen und Betrieb

### Grenzen der Node.js-TLS-API und mögliche Weiterentwicklung

Implementierte Kettenergänzung: Fehlende Aussteller werden ausschließlich aus den Standard-Vertrauenszertifikaten des laufenden Node.js-Prozesses ergänzt (`tls.getCACertificates('default')`; bei älteren Node-Versionen nur die eingebauten `tls.rootCertificates`). Ausstellername, `checkIssued` und Signaturprüfung müssen passen; bei mehreren unterschiedlichen passenden Zertifikaten wird nicht geraten. Keine AIA-Netzwerkabrufe. Maximal 12 Zertifikate und Fingerprint-basierte Duplikat-/Zyklensperren begrenzen die Ergänzung. Vollständige Details und PEM-Export sind auch für ergänzte Zertifikate verfügbar.

Die Oberfläche trennt „Vom TLS-Stack geliefert“ und „Lokal ergänzt · Truststore“ sichtbar. Diese Ergänzung erzeugt einen signaturverknüpften Anzeigepfad, nicht zwingend den intern validierten Pfad. Sie ändert das vom TLS-Stack ermittelte Vertrauensurteil nicht. Die ursprüngliche Herkunft der TLS-Stack-Zertifikate bleibt unbekannt; der Abschnitt darf deshalb nicht als nachweislich vom Server gesendet bezeichnet werden. Nicht lokal verfügbare oder mehrdeutige Aussteller bleiben unergänzt.

Für selbstsignierte Root-CA-Zertifikate zeigt die Kettenliste separat die lokale Truststore-Zugehörigkeit. Bei lokal ergänzten Roots reicht die Kennzeichnung „Lokaler Vertrauensanker“; ein zusätzliches Badge entfällt. In den Details wird die Zugehörigkeit nicht wiederholt. Das Backend vergleicht das konkrete Zertifikat anhand seines SHA-256-Fingerprints mit den verwendeten lokalen Vertrauenszertifikaten (`inTrustStore`). „Im lokalen Truststore“ wird grün, „Nicht im lokalen Truststore“ neutral angezeigt: Eine andere Kette kann trotzdem vertrauenswürdig sein. Root-Rolle, Zertifikatsquelle und das vom TLS-Stack geprüfte Kettenvertrauen bleiben eigenständige Angaben; das Mitsenden eines Roots begründet kein Vertrauen.

Bei einer cross-signierten CA wird außerdem eine lokal vertraute, selbstsignierte Variante berücksichtigt: Subject und öffentlicher Schlüssel (DER-kodiertes SPKI) müssen identisch sein, Selbstsignatur und Signatur des vorhergehenden untergeordneten Zertifikats müssen sich verifizieren lassen. Eine eindeutige Variante erscheint als „Lokaler Vertrauensanker“ mit dem expliziten Übergang „Gleiche CA · gleicher Schlüssel“. Das cross-signierte Original bleibt sichtbar; der Übergang ist keine Ausstellerbeziehung zwischen diesen beiden Zertifikaten. Die lokale Variante kann den Pfad ab dem untergeordneten Zertifikat verankern, ohne den externen Cross-Signing-Aussteller zu benötigen. Dieser Übergang wird bei der lokalen Signaturdiagnose nicht fälschlich als Ausstellerkante geprüft. Der tatsächlich intern verwendete Pfad bleibt weiterhin unbekannt.

Die cross-signierte Variante wird bewusst nicht als „ungenutzt“ markiert. Beispielsweise ist bei `example.com` die von AAA signierte Variante von `SSL.com TLS ECC Root CA 2022` für den nachgewiesenen direkten Pfad zum lokalen, selbstsignierten SSL.com-Root nicht erforderlich. Daraus folgt jedoch nicht, dass Node.js sie bei der konkreten Validierung tatsächlich nicht verwendet hat. Ohne verlässlichen Zugriff auf den intern ausgewählten Validierungspfad bleibt die Oberfläche unverändert; eine solche Nutzungskennzeichnung ist erst mit einer weitergehenden Pfadanalyse sinnvoll.

Node.js bleibt für den Webserver und einfache TLS-Prüfungen geeignet. Für eine tiefere Diagnose begrenzt die derzeit verwendete TLS-API jedoch die verfügbaren Informationen:

- `getPeerCertificate(true)` liefert nicht zuverlässig den vollständigen, tatsächlich verwendeten Validierungspfad. Die angezeigte Kette ist deshalb nicht zwingend identisch mit dem von OpenSSL validierten Pfad.
- Die Herkunft einzelner Zertifikate (vom Server gesendet oder aus dem lokalen Truststore ergänzt) wird nicht zuverlässig ausgewiesen. Die Anzeige darf daher nicht pauschal als ausschließlich vom Server gelieferte Kette bezeichnet werden.
- Bei einem abgelehnten Handshake fehlen häufig ausgehandelte TLS-Version, Cipher Suite und Schlüsselaushandlungsparameter. Ein Fehlercode allein belegt nicht die konkret vom Server angebotene Version oder DH-Bitanzahl.
- Die bisherige Umsetzung prüft keine Sperrung über OCSP/CRLs. Bestandene Domain-, Laufzeit- und Vertrauensprüfungen sind daher keine umfassende Gültigkeits- oder Sicherheitsgarantie; der Sperrstatus bleibt ausdrücklich „Nicht geprüft“.

Cross-signierte CA-Zertifikate können in der betrachteten Kette als Intermediate dienen, obwohl ihr Name „Root CA“ enthält. Ein fehlender angezeigter Root bedeutet nicht automatisch einen Vertrauensfehler: Die Validierung kann einen lokal bekannten Vertrauensanker verwenden. Ein Zertifikat allein anhand des Ausstellernamens an die Anzeige anzuhängen wäre jedoch nicht ausreichend.

Mögliche Weiterentwicklung: Node.js als Webserver beibehalten und den Inspektionskern gezielt um einen separaten OpenSSL-Prozess erweitern. Vor einer Umsetzung muss geprüft werden, welche Informationen die eingesetzte OpenSSL-Version zuverlässig und auswertbar liefert. OpenSSL wird bereits zum Lesen von Zertifikatsdetails verwendet; daraus folgt noch keine vollständige Handshake- oder Pfadanalyse.

Ziele einer solchen Erweiterung:

- Serverkette separat erfassen und Herkunft eindeutig belegen.
- Tatsächlich verwendeten Validierungspfad und lokalen Vertrauensanker nachvollziehen; ergänzte Zertifikate sichtbar von der Serverkette trennen.
- Verfügbare Handshake-Nachrichten für präzisere Fehlerdiagnosen auswerten. Nicht jeder Server liefert bei einem Abbruch eine Versionsangabe; eine gewählte Version beschreibt nicht alle unterstützten Versionen.
- OCSP-/CRL-Prüfungen als gesonderte Funktion untersuchen, einschließlich eigener Netzwerklimits und SSRF-Schutz für Zertifikats-URLs.

Die weitergehende OpenSSL-Analyse ist eine dokumentierte Entwicklungsrichtung, keine bereits implementierte Funktion. Die lokale Anzeigepfad-Ergänzung ist davon unabhängig bereits umgesetzt. OpenSSL allein garantiert weder Herkunftsangaben noch den vollständigen Validierungspfad. DNS-Pinning, Sperren privater/reservierter Ziele, Zeit- und Anfragelimits sowie die Mindestversion TLS 1.2 sollen erhalten bleiben.

Öffentliche IPv4- und IPv6-Domains auf einem frei wählbaren Port (Standard 443). A- und AAAA-Einträge werden parallel aufgelöst, geprüft und für den TLS-Verbindungsaufbau festgesetzt (Schutz vor DNS-Rebinding). Node.js verwendet Happy Eyeballs mit einem Familien-Fallback nach 250 ms und einem Gesamt-Verbindungslimit von 8 Sekunden. Fehlt eine Adressfamilie, kann die andere verwendet werden. Es wird ein erreichbarer Verbindungsweg geprüft, nicht jedes IPv4-/IPv6-Ziel separat; unterschiedliche Zertifikate pro Ziel werden daher nicht vollständig erfasst. Die verwendete Adresse und Familie stehen im Verbindungs-Tab und in `connection.address` / `connection.family`.

Es wird mindestens TLS 1.2 verlangt. Bei einem fehlgeschlagenen Handshake zeigt „Verbindung“ bekannte Endpunktdaten und die Fehlerursache; nicht ausgehandelte Werte bleiben nicht verfügbar. Beliebige Zielports erhöhen das Missbrauchsrisiko als Portscanner: Bei öffentlichem Betrieb zusätzlich Port-Allowlist/Egress-Regeln und strenge Zugriffslimits vorsehen.

Sobald ein zurückgegebener A-/AAAA-Eintrag privat oder reserviert ist, bleibt die Domain gesperrt — auch bei gemischten öffentlichen/privaten Antworten. IPv6 erlaubt konservativ reguläres Global Unicast (`2000::/3`) ohne spezielle Protokoll-, Dokumentations- und 6to4-Bereiche. Loopback, ULA, Link-Local, Multicast, IPv4-Mapped-Adressen und NAT64/Übergangsadressen werden nicht zugelassen. Dual-Stack hebt den Schutz für Split-DNS-/LAN-Ziele nicht auf. Keine OCSP-/CRL-Sperrprüfung, kein CT-Check und kein vollständiger TLS-Sicherheitsscan. Vertrauen entspricht dem lokalen Node.js-Truststore, nicht zwingend jedem Browser. Keine Aussage zur Seriosität einer Website.

Die Verbindung wird auch bei einem ungültigen Zertifikat aufgebaut, damit die Details sichtbar bleiben. Vertrauens-, Namens- und Laufzeitfehler werden separat ausgewiesen. Es werden keine HTTP-Inhalte vom Ziel abgerufen.

Ein abgelaufenes Zertifikat ist ein Prüfergebnis mit Warnung, kein fehlgeschlagener Request. Netzwerkabbrüche, abgelehnte Verbindungen, nicht erreichbare Ziele und TLS-Handshake-Fehler haben eigene übersetzte Fehlermeldungen. Bei einem Verbindungsabbruch liegen möglicherweise keine Zertifikatsdaten vor; eine erneute Prüfung kann erfolgreich sein.

Die API liefert pro Zertifikat `issues` und `selfSigned` sowie `diagnostics.authorization` mit Fehlercode, zugeordneten Zertifikatsindizes und technischem TLS-Code. Ein fehlender Aussteller oder nicht eindeutig lokalisierbarer Vertrauensfehler wird ausdrücklich als Kettenproblem mit leerer Indexliste ausgegeben. Die ergänzenden Einzelprüfungen ersetzen keine vollständige PKIX-Pfadvalidierung; das Vertrauensurteil bleibt das des TLS-Stacks. „Kein zugeordnetes Problem“ ist keine eigenständige Vertrauensbestätigung.

Für öffentlichen Betrieb: HTTPS-Reverse-Proxy, Authentifizierung/Rate-Limits am Proxy und Egress-Firewall vorsehen. Das eingebaute Limit (20 Prüfungen/Minute pro direkter Client-IP, 8 parallel) ist kein Ersatz für einen Produktionsschutz. Hinter einem Proxy wird dessen IP verwendet; Forwarded-Header werden bewusst nicht vertraut. Domainnamen stehen in der API-URL und können in Proxy-Logs erscheinen.
