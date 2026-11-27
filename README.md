# TLS Inspector

Inspect TLS certificates and connection details from your browser or
terminal. View certificate chains, identity information and trust checks
in a Windows 2000-inspired web interface or a compact CLI.

This is a small experimental project I built for fun and exploration,
not a production-ready security tool.

![TLS Inspector showing successful certificate checks for github.com](docs/screenshots/github-com.webp)

## CLI

The CLI uses the same inspection core as the web interface, without a running web server:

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

![TLS Inspector CLI output excerpt showing successful certificate checks for github.com](docs/screenshots/github-com-cli.webp)

*CLI output excerpt (English); omitted certificate details are marked in the image.*

Field labels and values share a consistent column across the entire
certificate chain, with one field/value pair per line. Connection details
are aligned separately. Longer values wrap with
indented continuation lines. Output uses 80 columns when the terminal
width is unavailable. Validated paths retain one certificate per line.
Validity end dates are highlighted in yellow when at most 14 days remain,
and in red after expiry. The warning alone does not fail certificate checks.

Terminal output shows the result and error codes directly below the title. Each certificate shows its CN, SANs, serial number, source and findings; errors and affected validity dates appear in red. The successfully validated path follows the chain, with connection details at the end. `--verbose` adds the subject, fingerprint, EKU and policy OIDs. Colors are enabled only in terminals; `--no-color` and `NO_COLOR` disable them. Certificate fields are sanitized to remove terminal control characters. For machine-readable output, use `node cli.js … --json` directly so npm does not add extra lines.

Exit codes: **0** for passed certificate checks (revocation status still unchecked), **1** for failed certificate checks, **2** for input, network or export errors. Available partial information is preserved after handshake failures. Exports do not overwrite existing files. By default, the same DNS/SSRF restrictions apply as on the web. Only the CLI can use `--allow-private` to allow internal domains, single-label hostnames, `localhost` and IP addresses; this uses the operating system resolver, including the hosts file. The web API provides no such override. Resolved addresses remain pinned and timeouts still apply. IP targets are checked against IP SANs and send no DNS SNI. OpenSSL library and CA bundle settings remain unchanged; `TLS_CA_FILE` can specify a bundle containing custom internal CAs.

### Koffi/OpenSSL prototype

Active inspection uses OpenSSL 3 directly through Koffi. `node:net` handles only TCP and Happy Eyeballs; TLS runs through OpenSSL memory BIOs. No `node:tls`, no `openssl` subprocess and no command-output parsing. Test certificates and local TLS test servers also use the library. Test scripts only launch the Node.js web server as a process.

`SSL_get_peer_cert_chain()` returns the certificates sent over **the same connection**, in their original order. They remain marked as `source: 'server'`. The PEM chain export contains only these certificates, without local additions. There is no second probe handshake anymore.

After the handshake, `X509_verify_cert()` checks the same peer certificates against the configured CA bundle, using the TLS server purpose and security level 2. Only on success is the path retrieved through `X509_STORE_CTX_get0_chain()` returned as `validatedChain`. This is the path actually validated by this explicit OpenSSL check, not a guessed display path. The hostname is checked separately using `X509_check_host()`. Failed path-building attempts are not shown as validated chains. OpenSSL's numeric verification code, depth and original message are available in `connection.verification`.

Signature algorithms and policy OIDs are read through X.509/ASN.1 library functions. `X509_print_ex()` only generates the optional full technical view; its text is not parsed for diagnostics. Node.js `X509Certificate` from `node:crypto` remains in use for structured certificate fields and local signature checks.

A German and English website with a Windows 2000 look: General, Certificate chain and Connection. Real server-side TLS inspection, no sample data.

## Getting started

Requirements: Node.js ≥ 22, Koffi and the OpenSSL 3 shared libraries. Linux defaults to `libssl.so.3`, `libcrypto.so.3` and `/etc/ssl/certs/ca-certificates.crt`. Explicit paths can be configured with `OPENSSL_SSL_LIBRARY`, `OPENSSL_CRYPTO_LIBRARY` and `TLS_CA_FILE`. macOS and Windows require supplied OpenSSL 3 libraries and an explicit PEM CA bundle; only Linux has been tested so far. Koffi provides native builds for common platforms but does not replace an OpenSSL installation.

```sh
cd ~/Desktop/tls-inspector
npm ci
npm start
```

Open http://127.0.0.1:3000. Tests: `npm test`. Set `PORT` for a different port and `HOST` for the bind address.

Browser tests: `npm ci`, `npx playwright install chromium`, `npm run test:browser`. Deterministic UI tests cover German/English at widths of 320, 390, 768 and 1280 pixels, horizontal overflow, certificate selection, language switching, export, help and reset. They start a separate server on an available port. Optionally, `UI_SCREENSHOTS=/path` saves screenshots of all tabs. Certificate data is simulated only in these tests, not in the application.

## Features

- After completion, the status bar shows the server-side inspection duration in rounded milliseconds, including API errors. A monotonic clock measures from the start of input validation to the result, including DNS, TLS and certificate assessment; browser network time and response transfer are excluded. Requests rejected by rate/concurrency limits and browser-only network errors have no inspection duration.

- Domain input with an optional port (1–65535), e.g. `tls-v1-1.badssl.com:1011`. The default is port 443. Pasted HTTP/HTTPS URLs are immediately reduced to their hostname and explicit port; path, query and fragment are ignored. Without an explicit port, even HTTP URLs use 443. Credentials and IP literals are not automatically accepted. The API accepts `domain:port`, not URLs; only TLS handshakes are sent.
- TLS handshake with SNI and hostname checks, local trust verification, validity period and remaining days
- Certificate chain, subject, issuer, SANs, serial number, signature and key algorithms
- SHA-256/512/1 fingerprints, key usage, full OpenSSL extensions and PEM export
- DV/OV/EV classification through standardized CA/Browser Forum policy OIDs; otherwise explicitly “Unknown” (including unmapped vendor-specific EV policies)
- Consistent validation badges in results, policy details and help: blue for DV, teal for OV, dark orange for EV; unknown/not applicable are neutral gray. Text labels remain visible; colors identify the type, not a security rating.
- TLS version, cipher, ALPN, ephemeral key and target address
- Keyboard-accessible tabs, responsive layout, loading and error states
- Compact desktop overview with identity, validity and validation cards, plus separate check-status indicators. Details are organized into identity, cryptography, policies, fingerprints and original certificate sections that can be expanded individually. All original technical values are preserved.
- The Certificate chain tab combines selection and full certificate details with name, role and position. On desktop, the list appears to the left of the details; on mobile, above them. The server certificate is selected initially. Issue indicators are visible directly in the list; overview links select the affected certificate. A CA certificate is not labeled as a root solely because of its position.
- Certificate issues are assigned specifically: validity, domain matching on the server certificate, signature verification against the displayed issuer and CA designation. If the TLS stack reports a self-signed, untrusted root, that exact entry is marked, rather than the entire chain. The overview, chain entry and details identify affected certificates. Trusted self-signed roots are not treated as errors.
- The Connection tab separates TLS/ALPN metrics, target address and cryptography. Mobile layout: edge-to-edge window, compact header after inspection, short tab labels, larger touch targets and wrapping technical values instead of squeezed desktop tables.
- Font sizes, spacing and layout dimensions use `rem` instead of CSS zoom. At widths of 900 pixels and above, a shared base size enlarges the display by 15%. The percentage-based size respects browser font-size preferences; fine Win2000 borders remain 1–2 pixels wide.
- Functional menus: File (PEM export of the selected certificate or server-sent chain, reset), View (tabs), Help (inspection scope and DV/OV/EV). Chain export includes all certificates with `source: 'server'` in their original order in one PEM file, without local additions. Exports are disabled when the corresponding certificates are unavailable. Native menu disclosures and modal help dialogs support keyboard navigation and Escape.

## Translations / internationalization

- Language selection in the menu bar; the preference is stored in `localStorage` under `tls-inspector.locale`. Without a saved preference, `navigator.languages` is evaluated, including regional tags (e.g. `de-AT`). Unsupported languages fall back to English. Blocked browser storage does not interfere with language selection.
- Texts are stored in `public/locales/de.js` and `public/locales/en.js`, using stable keys and named placeholders. `public/i18n.js` contains registration, fallback and `Intl.PluralRules`. Date, time and plural formatting use `Intl`.
- To add a language, create a locale file with the same keys, import it in `public/i18n.js` and register it in `locales` with its native language name and formatting locale. The dropdown and allowed static server routes are generated automatically. `npm test` checks keys and placeholders for all registered languages.
- Static HTML texts use `data-i18n`; accessible labels use `data-i18n-aria-label`. Translations are plain text, not HTML; dynamic values are escaped when rendering HTML. Language switching preserves the result, domain, active tab, selected certificate and expanded detail groups without another TLS request.
- API data is language-neutral: errors as `{ "error": { "code": "INVALID_DOMAIN" } }`, validation types `DV`, `OV`, `EV`, `UNKNOWN`, `NA`, missing values as `null`. Limitations are returned as stable keys. Subject, issuer, OIDs, OpenSSL output and technical TLS errors retain their original values and are not translated. This replaces the original API format with German descriptive texts.

## Limitations and operation

### Display path and trust verification

Missing issuers are added exclusively from the configured PEM CA bundle. Issuer name, `checkIssued` and signature verification must match; multiple distinct matching certificates are not resolved by guessing. No AIA network requests. A maximum of 12 certificates and fingerprint-based duplicate/cycle protection limit completion. Full details and PEM export are also available for added certificates.

The interface distinguishes “Sent by the server” from “Added locally · Trust store”. Completion creates a signature-linked display path, not necessarily the validated path. It does not change OpenSSL's trust verdict. The successfully validated path can be expanded separately.

For self-signed root CA certificates, the chain list separately shows local trust store membership. For locally added roots, “Local trust anchor” is sufficient; no additional badge is shown. Membership is not repeated in the details. The backend compares the specific certificate's SHA-256 fingerprint with the local trust certificates in use (`inTrustStore`). “In the local trust store” appears in green and “Not in the local trust store” in a neutral style: another chain may still be trusted. Root role, certificate source and chain trust checked by the TLS stack remain independent properties; sending a root does not establish trust.

For a cross-signed CA, a locally trusted, self-signed variant is considered when subject and SPKI are identical and both its self-signature and the subordinate certificate's signature verify. The original remains visible; “Same CA · same key” does not indicate an issuer relationship between variants. Server-sent certificates whose SHA-256 fingerprint is absent from the successfully validated path appear in neutral gray with “Not in the validated path”. They remain selectable and exportable; active selection and issue indicators remain visible. This label does not mean “invalid”, “untrusted” or “never considered during path building”. It is omitted when validation fails or path data is unavailable.

### Prototype limitations

- Native library calls run synchronously on the event loop. Network timeouts do not impose a hard limit on the CPU time of a single native call. Isolation, load testing and review of FFI resource management are required before public production use. A native error may terminate the process.
- Library files and a CA bundle must be supplied on every platform. The system CA bundle is **not** the previous Node.js trust store; trust verdicts may differ. Windows/macOS operating system certificate stores are not imported automatically.
- An OpenSSL path error initially represents the first reported problem, not a complete error list. Local individual checks supplement this but do not replace PKIX validation.
- After rejected handshakes, negotiated values remain unknown. Error causes are classified through numeric OpenSSL codes, not inferred from message text or domain names.
- No OCSP/CRL or CT checks, and no complete TLS security scan.

TLS network data and outgoing BIO data are limited to 512 KiB; incoming chains and validated paths to twelve certificates. Koffi/OpenSSL remain native, operating-system-dependent runtime dependencies.

Public IPv4 and IPv6 domains on a configurable port (default 443). A and AAAA records are resolved in parallel, checked and pinned for the TLS connection (protection against DNS rebinding). Node.js uses Happy Eyeballs with a family fallback after 250 ms and an overall connection timeout of 8 seconds. If one address family is missing, the other can be used. One reachable connection path is checked, not every IPv4/IPv6 target separately; differing certificates per target are therefore not fully captured. The address and family used appear in the Connection tab and in `connection.address` / `connection.family`.

At least TLS 1.2 is required. After a failed handshake, Connection shows known endpoint data and the error cause; values that were not negotiated remain unavailable. Arbitrary target ports increase the risk of abuse as a port scanner: public deployments should additionally use port allowlists/egress rules and strict access limits.

If any returned A/AAAA record is private or reserved, the domain remains blocked, including mixed public/private responses. IPv6 conservatively allows regular global unicast (`2000::/3`), excluding special protocol, documentation and 6to4 ranges. Loopback, ULA, link-local, multicast, IPv4-mapped addresses and NAT64/transition addresses are not allowed. Dual-stack support does not remove protection for split-DNS/LAN targets. Trust reflects the configured local CA bundle, not necessarily every browser. No claim is made about a website's legitimacy.

The connection is established even with an invalid certificate so its details remain visible. Trust, name and validity errors are reported separately. No HTTP content is retrieved from the target.

An expired certificate is an inspection result with a warning, not a failed request. Connection resets, refused connections, unreachable targets and TLS handshake failures have their own translated error messages. Certificate data may be unavailable after a connection reset; another inspection may succeed.

The API returns `issues` and `selfSigned` per certificate, plus `diagnostics.authorization` with an error code, assigned certificate indices and a technical TLS code. A missing issuer or trust error that cannot be localized unambiguously is explicitly returned as a chain issue with an empty index list. Supplemental individual checks do not replace full PKIX path validation; the trust verdict remains that of the TLS stack. “No assigned issue” is not an independent confirmation of trust.

For public deployment, use an HTTPS reverse proxy, authentication/rate limits at the proxy and an egress firewall. The built-in limit (20 inspections/minute per direct client IP, 8 concurrent) is not a substitute for production protection. Behind a proxy, its IP is used; forwarded headers are deliberately not trusted. Domain names appear in the API URL and may be recorded in proxy logs.
