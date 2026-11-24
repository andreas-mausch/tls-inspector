# Weiterentwicklung

## 1. Serverkette und Validierungspfad erfassen

- [x] OpenSSL 3 direkt über Koffi anbinden; Node.js als Webserver beibehalten. Kein `node:tls` und keine OpenSSL-Prozesse.
- [x] Tatsächlich gesendete Serverkette derselben Verbindung erfassen, inklusive Reihenfolge und eindeutiger Herkunft.
- [x] Den von der expliziten OpenSSL-Prüfung validierten Pfad und Vertrauensanker auslesen; bei Fehlern keinen validierten Pfad behaupten.
- [x] Serverkette, lokale Ergänzungen und validierten Pfad in der Oberfläche klar unterscheiden.
- [x] Einen Export der tatsächlich gesendeten Serverkette anbieten.
- [ ] Cross-signierte Zertifikate nur dann als tatsächlich ungenutzt markieren, wenn der verwendete Pfad dies belegt.
- [ ] Tests für vollständige/unvollständige Ketten, Cross-Signing, alternative Roots und nicht vertrauenswürdige Roots ergänzen.

Die bestehende Kettenergänzung zeigt einen Anzeigepfad. Der Koffi-Prototyp liefert zusätzlich den erfolgreichen Pfad der expliziten `X509_verify_cert()`-Prüfung. Native Ressourcenverwaltung, Lastverhalten und Plattform-Bereitstellung müssen vor Produktionsbetrieb weiter abgesichert werden.

- [ ] Native Prüfung isolieren und harte CPU-/Speicherlimits untersuchen; einzelne synchrone FFI-Aufrufe sind nicht durch den Netzwerk-Timer abbrechbar.
- [ ] OpenSSL-Bibliotheken und CA-Bundle für macOS/Windows bereitstellen und testen; Änderung gegenüber dem bisherigen Node.js-Truststore berücksichtigen.

## 2. Sperrstatus prüfen

- [ ] OCSP- und CRL-Unterstützung samt kryptografischer Antwortprüfung untersuchen.
- [ ] Sperrstatus nach Anzeige der Zertifikatsdaten asynchron nachladen.
- [ ] Zustände unterscheiden: nicht gesperrt, gesperrt, unbekannt und nicht geprüft.
- [ ] Kurze Zeitlimits, Größenlimits und einen an die Antwortgültigkeit gebundenen Cache vorsehen.
- [ ] Zertifikats-URLs gegen SSRF absichern; auch Redirects, DNS-Rebinding und private/reservierte Ziele berücksichtigen.
- [ ] Timeouts, fehlende Endpunkte und ungültige Antworten niemals als „Nicht gesperrt“ behandeln.
- [ ] Tests für widerrufene Zertifikate, ungültige/signierte Antworten und nicht erreichbare Dienste ergänzen.

## 3. TLS-Fehler präziser erklären

- [ ] Verfügbare Handshake-Nachrichten für bessere Diagnosen auswerten.
- [ ] Vom Server gewählte TLS-Version auch bei Abbrüchen anzeigen, sofern nachweisbar.
- [ ] Protokollkonflikte, schwache Schlüssel und fehlende gemeinsame Verfahren unterscheiden.
- [ ] Fragmentierte Nachrichten und TLS-1.2-/TLS-1.3-Unterschiede testen.
- [ ] Unbekannte Werte ausdrücklich unbekannt lassen; keine Versionen oder Schlüsselgrößen aus Domainnamen ableiten.

Ein ServerHello beschreibt die für einen Versuch gewählte Version, nicht alle unterstützten Versionen. Manche Server senden nur einen Fehler-Alert und nennen keine Version.

## 4. Kompakte Begriffshilfen

- [ ] Kurze, bei Bedarf aufrufbare Erklärungen für SAN, Cipher Suite, Truststore und Cross-Signing ergänzen.
- [ ] Deutsch und Englisch unterstützen; Hilfen tastaturbedienbar und mobil nutzbar gestalten.
- [ ] Rolle, Herkunft, Truststore-Zugehörigkeit und Kettenvertrauen weiterhin getrennt erklären.
- [ ] Die Oberfläche kompakt halten, ohne zusätzliche dauerhafte Textblöcke.

## Übergreifende Anforderungen

- [ ] DNS-Pinning, Sperren privater/reservierter Ziele, Zeit-/Anfragelimits und mindestens TLS 1.2 beibehalten.
- [x] OpenSSL-Unterprozesse durch direkten Bibliothekszugriff ersetzen.
- [ ] Keine umfassende Gültigkeits- oder Sicherheitsgarantie aus Teilprüfungen ableiten.
- [ ] Neue Funktionen mit Unit-/Integrationstests und Browserchecks für beide Sprachen und mobile Layouts absichern.
- [ ] README und Hilfetexte bei Änderungen an Prüfumfang oder Datenherkunft aktualisieren.

Empfohlener nächster Schritt: Koffi-Prototyp härten und auf weiteren Plattformen testen. Die Sperrprüfung bleibt die wichtigste fachliche Lücke, benötigt aber eine eigene abgesicherte Netzwerk- und Validierungslogik.
