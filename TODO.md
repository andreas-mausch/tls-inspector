# Weiterentwicklung

## 1. Sperrstatus prüfen

- [ ] OCSP- und CRL-Unterstützung samt kryptografischer Antwortprüfung untersuchen.
- [ ] Sperrstatus nach Anzeige der Zertifikatsdaten asynchron nachladen.
- [ ] Zustände unterscheiden: nicht gesperrt, gesperrt, unbekannt und nicht geprüft.
- [ ] Kurze Zeitlimits, Größenlimits und einen an die Antwortgültigkeit gebundenen Cache vorsehen.
- [ ] Zertifikats-URLs gegen SSRF absichern; auch Redirects, DNS-Rebinding und private/reservierte Ziele berücksichtigen.
- [ ] Timeouts, fehlende Endpunkte und ungültige Antworten niemals als „Nicht gesperrt“ behandeln.
- [ ] Tests für widerrufene Zertifikate, ungültige/signierte Antworten und nicht erreichbare Dienste ergänzen.

## 2. TLS-Fehler präziser erklären

- [ ] Verfügbare Handshake-Nachrichten für bessere Diagnosen auswerten.
- [ ] Vom Server gewählte TLS-Version auch bei Abbrüchen anzeigen, sofern nachweisbar.
- [ ] Protokollkonflikte, schwache Schlüssel und fehlende gemeinsame Verfahren unterscheiden.
- [ ] Fragmentierte Nachrichten und TLS-1.2-/TLS-1.3-Unterschiede testen.
- [ ] Unbekannte Werte ausdrücklich unbekannt lassen; keine Versionen oder Schlüsselgrößen aus Domainnamen ableiten.

Ein ServerHello beschreibt die für einen Versuch gewählte Version, nicht alle unterstützten Versionen. Manche Server senden nur einen Fehler-Alert und nennen keine Version.

## 3. Kompakte Begriffshilfen

- [ ] Kurze, bei Bedarf aufrufbare Erklärungen für SAN, Cipher Suite, Truststore und Cross-Signing ergänzen.
- [ ] Deutsch und Englisch unterstützen; Hilfen tastaturbedienbar und mobil nutzbar gestalten.
- [ ] Rolle, Herkunft, Truststore-Zugehörigkeit und Kettenvertrauen weiterhin getrennt erklären.
- [ ] Die Oberfläche kompakt halten, ohne zusätzliche dauerhafte Textblöcke.

## Übergreifende Anforderungen

- [ ] DNS-Pinning, Sperren privater/reservierter Ziele, Zeit-/Anfragelimits und mindestens TLS 1.2 beibehalten.
- [ ] Keine umfassende Gültigkeits- oder Sicherheitsgarantie aus Teilprüfungen ableiten.
- [ ] Neue Funktionen mit Unit-/Integrationstests und Browserchecks für beide Sprachen und mobile Layouts absichern.
- [ ] README und Hilfetexte bei Änderungen an Prüfumfang oder Datenherkunft aktualisieren.

Empfohlener nächster Schritt: Sperrstatusprüfung untersuchen. Sie bleibt die wichtigste fachliche Lücke, benötigt aber eine eigene abgesicherte Netzwerk- und Validierungslogik.
