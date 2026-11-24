# TLS Inspector

## CLI

Die CLI verwendet denselben Prüfkern wie die Weboberfläche, ohne laufenden Webserver:

```bash
npm run cli -- andreas-mausch.de
npm run cli -- https://example.com:8443/path --lang en --verbose
node cli.js example.com --json
node cli.js example.com --export-chain example-server-chain.pem
node cli.js example.com --export-leaf example-leaf.pem
node cli.js nas.local:8443 --allow-private
node cli.js 192.168.1.2 --allow-private
node cli.js '[::1]:8443' --allow-private
node cli.js --help
```

Die Terminalausgabe zeigt direkt unter dem Titel das Ergebnis samt Fehlercodes. Jedes Zertifikat zeigt CN, SANs, Herkunft und Befunde; Fehler und betroffene Gültigkeitsdaten erscheinen rot. Der erfolgreich validierte Pfad folgt der Kette, Verbindungsdetails stehen am Ende. `--verbose` ergänzt Subject, Seriennummer, Fingerprint, EKU und Policy-OIDs. Farben sind nur im Terminal aktiv; `--no-color` und `NO_COLOR` deaktivieren sie. Zertifikatsfelder werden von Terminal-Steuerzeichen bereinigt. Für maschinenlesbare Ausgabe direkt `node cli.js … --json` verwenden, damit npm keine zusätzlichen Zeilen ausgibt.

Exitcodes: **0** für bestandene Zertifikatsprüfungen (Sperrstatus weiterhin ungeprüft), **1** bei nicht bestandenen Zertifikatsprüfungen, **2** bei Eingabe-, Netzwerk- oder Exportfehlern. Bei Handshakefehlern bleiben verfügbare Teilinformationen erhalten. Exporte überschreiben keine vorhandenen Dateien. Standardmäßig gelten dieselben DNS-/SSRF-Sperren wie im Web. Nur die CLI kann mit `--allow-private` interne Domains, Einzelhostnamen, `localhost` und IP-Adressen freigeben; dabei wird der Betriebssystem-Resolver inklusive Hosts-Datei verwendet. Die Web-API bietet keine solche Freigabe. Aufgelöste Adressen bleiben gepinnt und die Zeitlimits bestehen. IP-Ziele werden gegen IP-SANs geprüft und senden kein DNS-SNI. OpenSSL-Bibliotheken und CA-Bundle-Einstellungen bleiben unverändert; `TLS_CA_FILE` kann ein Bundle mit eigenen internen CAs angeben.

### Koffi/OpenSSL-Prototyp

Die aktive Prüfung verwendet direkt OpenSSL 3 über Koffi. `node:net` übernimmt ausschließlich TCP und Happy Eyeballs; TLS läuft über OpenSSL-Memory-BIOs. Kein `node:tls`, kein `openssl`-Unterprozess und kein Parsen von Kommandoausgaben. Auch die Testzertifikate und lokalen TLS-Testserver verwenden die Bibliothek. Testskripte starten lediglich den Node.js-Webserver als Prozess.

`SSL_get_peer_cert_chain()` liefert die gesendeten Zertifikate **derselben Verbindung** in ursprünglicher Reihenfolge. Diese bleiben als `source: 'server'` gekennzeichnet. Der PEM-Kettenexport enthält nur diese Zertifikate, keine lokalen Ergänzungen. Es gibt keinen zweiten Probe-Handshake mehr.

Nach dem Handshake prüft `X509_verify_cert()` dieselben Peer-Zertifikate gegen das konfigurierte CA-Bundle, mit dem Zweck TLS-Server und Sicherheitsniveau 2. Nur bei Erfolg wird der mit `X509_STORE_CTX_get0_chain()` ausgelesene Pfad als `validatedChain` ausgegeben. Dies ist der tatsächlich von dieser expliziten OpenSSL-Prüfung validierte Pfad, kein erratener Anzeigepfad. Der Hostname wird separat mit `X509_check_host()` geprüft. Fehlgeschlagene Pfadbauten erscheinen nicht als validierte Ketten. OpenSSLs numerischer Prüfcode, Tiefe und Originalmeldung stehen in `connection.verification`.

Signaturalgorithmen und Policy-OIDs werden über X.509-/ASN.1-Bibliotheksfunktionen ausgelesen. `X509_print_ex()` erzeugt lediglich die optionale technische Vollansicht; deren Text wird nicht für Diagnosen geparst. Node.js `X509Certificate` aus `node:crypto` bleibt für strukturierte Zertifikatsfelder und lokale Signaturprüfungen erhalten.

Website auf Deutsch und Englisch mit Windows-2000-Look: Allgemein, Zertifikatskette und Verbindung. Echte serverseitige TLS-Prüfung, keine Beispieldaten.

## Start

Voraussetzungen: Node.js ≥ 22, Koffi und die Shared Libraries von OpenSSL 3. Unter Linux werden standardmäßig `libssl.so.3`, `libcrypto.so.3` und `/etc/ssl/certs/ca-certificates.crt` verwendet. Mit `OPENSSL_SSL_LIBRARY`, `OPENSSL_CRYPTO_LIBRARY` und `TLS_CA_FILE` lassen sich explizite Pfade setzen. macOS und Windows benötigen bereitgestellte OpenSSL-3-Bibliotheken sowie ein explizites PEM-CA-Bundle; nur Linux wurde bisher getestet. Koffi liefert native Builds für verbreitete Plattformen, ersetzt aber nicht die OpenSSL-Installation.

```sh
cd ~/Desktop/tls-inspector
npm ci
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
- Funktionale Menüs: Datei (PEM-Export des ausgewählten Zertifikats oder der vom Server gesendeten Kette, Zurücksetzen), Ansicht (Tabs), Hilfe (Prüfumfang und DV/OV/EV). Der Kettenexport enthält alle Zertifikate mit `source: 'server'` in ihrer ursprünglichen Reihenfolge in einer PEM-Datei, keine eigenen lokalen Ergänzungen. Ohne verfügbare Zertifikate sind die jeweiligen Exporte deaktiviert. Native Menü-Disclosures und modale Hilfedialoge unterstützen Tastaturbedienung und Escape.

## Übersetzungen / Internationalisierung

- Sprachwahl in der Menüleiste; Präferenz in `localStorage` unter `tls-inspector.locale`. Ohne gespeicherte Präferenz wird `navigator.languages` ausgewertet, einschließlich regionaler Tags (z. B. `de-AT`). Nicht unterstützte Sprachen fallen auf Englisch zurück. Blockierter Browser-Speicher beeinträchtigt die Sprachwahl nicht.
- Texte stehen in `public/locales/de.js` und `public/locales/en.js`, mit stabilen Schlüsseln und benannten Platzhaltern. `public/i18n.js` enthält Registrierung, Fallback und `Intl.PluralRules`. Datums-, Zeit- und Pluralformatierung erfolgt mit `Intl`.
- Neue Sprache: eine Locale-Datei mit denselben Schlüsseln anlegen, in `public/i18n.js` importieren und in `locales` mit eigenem Sprachnamen und Format-Locale registrieren. Dropdown und erlaubte statische Server-Routen werden daraus automatisch erzeugt. `npm test` prüft Schlüssel und Platzhalter aller registrierten Sprachen.
- Statische HTML-Texte nutzen `data-i18n`, zugängliche Labels `data-i18n-aria-label`. Übersetzungen sind reiner Text, kein HTML; dynamische Werte werden beim HTML-Rendering escaped. Sprachwechsel erhält Ergebnis, Domain, aktiven Tab, ausgewähltes Zertifikat und aufgeklappte Detailgruppen, ohne erneute TLS-Anfrage.
- API-Daten sind sprachneutral: Fehler als `{ "error": { "code": "INVALID_DOMAIN" } }`, Validierungstypen `DV`, `OV`, `EV`, `UNKNOWN`, `NA`, fehlende Werte `null`. Einschränkungen werden als stabile Schlüssel geliefert. Subject, Issuer, OIDs, OpenSSL-Ausgabe und technische TLS-Fehler bleiben originalgetreu und werden nicht übersetzt. Dies ersetzt das ursprüngliche API-Format mit deutschen Beschreibungstexten.

## Grenzen und Betrieb

### Anzeigepfad und Vertrauensprüfung

Fehlende Aussteller werden ausschließlich aus dem konfigurierten PEM-CA-Bundle ergänzt. Ausstellername, `checkIssued` und Signaturprüfung müssen passen; bei mehreren unterschiedlichen passenden Zertifikaten wird nicht geraten. Keine AIA-Netzwerkabrufe. Maximal 12 Zertifikate und Fingerprint-basierte Duplikat-/Zyklensperren begrenzen die Ergänzung. Vollständige Details und PEM-Export sind auch für ergänzte Zertifikate verfügbar.

Die Oberfläche trennt „Vom Server gesendet“ und „Lokal ergänzt · Truststore“. Diese Ergänzung erzeugt einen signaturverknüpften Anzeigepfad, nicht zwingend den validierten Pfad. Sie ändert das OpenSSL-Vertrauensurteil nicht. Der erfolgreich validierte Pfad ist separat aufklappbar.

Für selbstsignierte Root-CA-Zertifikate zeigt die Kettenliste separat die lokale Truststore-Zugehörigkeit. Bei lokal ergänzten Roots reicht die Kennzeichnung „Lokaler Vertrauensanker“; ein zusätzliches Badge entfällt. In den Details wird die Zugehörigkeit nicht wiederholt. Das Backend vergleicht das konkrete Zertifikat anhand seines SHA-256-Fingerprints mit den verwendeten lokalen Vertrauenszertifikaten (`inTrustStore`). „Im lokalen Truststore“ wird grün, „Nicht im lokalen Truststore“ neutral angezeigt: Eine andere Kette kann trotzdem vertrauenswürdig sein. Root-Rolle, Zertifikatsquelle und das vom TLS-Stack geprüfte Kettenvertrauen bleiben eigenständige Angaben; das Mitsenden eines Roots begründet kein Vertrauen.

Bei einer cross-signierten CA wird eine lokal vertraute, selbstsignierte Variante berücksichtigt, wenn Subject und SPKI identisch sind und Selbstsignatur sowie die Signatur des untergeordneten Zertifikats passen. Das Original bleibt sichtbar; „Gleiche CA · gleicher Schlüssel“ ist keine Ausstellerbeziehung zwischen den Varianten. Vom Server gesendete Zertifikate, deren SHA-256-Fingerprint nicht im erfolgreich validierten Pfad vorkommt, erscheinen neutral grau mit „Nicht im validierten Pfad“. Sie bleiben auswählbar und exportierbar; die aktive Auswahl und Problemhinweise bleiben sichtbar. Die Kennzeichnung bedeutet nicht „fehlerhaft“, „unvertrauenswürdig“ oder „bei der Pfadsuche nie berücksichtigt“. Bei fehlgeschlagener Validierung oder fehlenden Pfaddaten entfällt sie.

### Grenzen des Prototyps

- Native Bibliotheksaufrufe laufen synchron auf dem Event Loop. Netzwerkzeitlimits begrenzen nicht hart die CPU-Zeit eines einzelnen nativen Aufrufs. Vor öffentlichem Produktionsbetrieb sind Isolation, Lasttests und Prüfung der FFI-Ressourcenverwaltung erforderlich. Ein nativer Fehler kann den Prozess beenden.
- Bibliotheksdateien und CA-Bundle müssen auf jeder Plattform bereitgestellt werden. Das System-CA-Bundle ist **nicht** der bisherige Node.js-Truststore; Vertrauensurteile können dadurch abweichen. Es werden keine Betriebssystem-Zertifikatsspeicher unter Windows/macOS automatisch importiert.
- Ein OpenSSL-Pfadfehler ist zunächst das erste gemeldete Problem, nicht eine vollständige Fehlerliste. Die lokalen Einzelprüfungen ergänzen dies, ersetzen aber keine PKIX-Validierung.
- Bei abgelehnten Handshakes bleiben ausgehandelte Werte weiterhin unbekannt. Fehlerursachen werden über numerische OpenSSL-Codes eingeordnet, nicht aus Meldungstexten oder Domainnamen abgeleitet.
- Keine OCSP-/CRL- oder CT-Prüfung und kein vollständiger TLS-Sicherheitsscan.

TLS-Netzwerkdaten und ausgehende BIO-Daten sind auf 512 KiB begrenzt; eingehende Ketten und validierte Pfade auf zwölf Zertifikate. Koffi/OpenSSL bleiben eine native, betriebssystemabhängige Laufzeitabhängigkeit.

Öffentliche IPv4- und IPv6-Domains auf einem frei wählbaren Port (Standard 443). A- und AAAA-Einträge werden parallel aufgelöst, geprüft und für den TLS-Verbindungsaufbau festgesetzt (Schutz vor DNS-Rebinding). Node.js verwendet Happy Eyeballs mit einem Familien-Fallback nach 250 ms und einem Gesamt-Verbindungslimit von 8 Sekunden. Fehlt eine Adressfamilie, kann die andere verwendet werden. Es wird ein erreichbarer Verbindungsweg geprüft, nicht jedes IPv4-/IPv6-Ziel separat; unterschiedliche Zertifikate pro Ziel werden daher nicht vollständig erfasst. Die verwendete Adresse und Familie stehen im Verbindungs-Tab und in `connection.address` / `connection.family`.

Es wird mindestens TLS 1.2 verlangt. Bei einem fehlgeschlagenen Handshake zeigt „Verbindung“ bekannte Endpunktdaten und die Fehlerursache; nicht ausgehandelte Werte bleiben nicht verfügbar. Beliebige Zielports erhöhen das Missbrauchsrisiko als Portscanner: Bei öffentlichem Betrieb zusätzlich Port-Allowlist/Egress-Regeln und strenge Zugriffslimits vorsehen.

Sobald ein zurückgegebener A-/AAAA-Eintrag privat oder reserviert ist, bleibt die Domain gesperrt — auch bei gemischten öffentlichen/privaten Antworten. IPv6 erlaubt konservativ reguläres Global Unicast (`2000::/3`) ohne spezielle Protokoll-, Dokumentations- und 6to4-Bereiche. Loopback, ULA, Link-Local, Multicast, IPv4-Mapped-Adressen und NAT64/Übergangsadressen werden nicht zugelassen. Dual-Stack hebt den Schutz für Split-DNS-/LAN-Ziele nicht auf. Vertrauen entspricht dem konfigurierten lokalen CA-Bundle, nicht zwingend jedem Browser. Keine Aussage zur Seriosität einer Website.

Die Verbindung wird auch bei einem ungültigen Zertifikat aufgebaut, damit die Details sichtbar bleiben. Vertrauens-, Namens- und Laufzeitfehler werden separat ausgewiesen. Es werden keine HTTP-Inhalte vom Ziel abgerufen.

Ein abgelaufenes Zertifikat ist ein Prüfergebnis mit Warnung, kein fehlgeschlagener Request. Netzwerkabbrüche, abgelehnte Verbindungen, nicht erreichbare Ziele und TLS-Handshake-Fehler haben eigene übersetzte Fehlermeldungen. Bei einem Verbindungsabbruch liegen möglicherweise keine Zertifikatsdaten vor; eine erneute Prüfung kann erfolgreich sein.

Die API liefert pro Zertifikat `issues` und `selfSigned` sowie `diagnostics.authorization` mit Fehlercode, zugeordneten Zertifikatsindizes und technischem TLS-Code. Ein fehlender Aussteller oder nicht eindeutig lokalisierbarer Vertrauensfehler wird ausdrücklich als Kettenproblem mit leerer Indexliste ausgegeben. Die ergänzenden Einzelprüfungen ersetzen keine vollständige PKIX-Pfadvalidierung; das Vertrauensurteil bleibt das des TLS-Stacks. „Kein zugeordnetes Problem“ ist keine eigenständige Vertrauensbestätigung.

Für öffentlichen Betrieb: HTTPS-Reverse-Proxy, Authentifizierung/Rate-Limits am Proxy und Egress-Firewall vorsehen. Das eingebaute Limit (20 Prüfungen/Minute pro direkter Client-IP, 8 parallel) ist kein Ersatz für einen Produktionsschutz. Hinter einem Proxy wird dessen IP verwendet; Forwarded-Header werden bewusst nicht vertraut. Domainnamen stehen in der API-URL und können in Proxy-Logs erscheinen.
