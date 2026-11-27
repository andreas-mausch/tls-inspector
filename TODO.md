# Roadmap

## 1. Check revocation status

- [ ] Investigate OCSP and CRL support, including cryptographic response verification.
- [ ] Load revocation status asynchronously after displaying certificate data.
- [ ] Distinguish states: not revoked, revoked, unknown and not checked.
- [ ] Use short timeouts, size limits and a cache tied to response validity.
- [ ] Protect certificate URLs against SSRF, including redirects, DNS rebinding and private/reserved targets.
- [ ] Never treat timeouts, missing endpoints or invalid responses as “Not revoked”.
- [ ] Add tests for revoked certificates, invalid/signed responses and unreachable services.

## 2. Explain TLS errors more precisely

- [ ] Evaluate available handshake messages for better diagnostics.
- [ ] Show the server-selected TLS version even after a failed handshake, where verifiable.
- [ ] Distinguish protocol conflicts, weak keys and the absence of shared algorithms.
- [ ] Test fragmented messages and TLS 1.2/TLS 1.3 differences.
- [ ] Keep unknown values explicitly unknown; never infer versions or key sizes from domain names.

A ServerHello describes the version selected for one attempt, not all supported versions. Some servers send only an error alert without specifying a version.

## 3. Compact terminology help

- [ ] Add short, on-demand explanations for SAN, cipher suites, trust stores and cross-signing.
- [ ] Support German and English; make help keyboard-accessible and usable on mobile devices.
- [ ] Continue explaining role, source, trust store membership and chain trust separately.
- [ ] Keep the interface compact without additional permanent text blocks.

## Cross-cutting requirements

- [ ] Retain DNS pinning, blocking of private/reserved targets, time/request limits and a minimum of TLS 1.2.
- [ ] Do not infer comprehensive validity or security guarantees from partial checks.
- [ ] Cover new features with unit/integration tests and browser checks for both languages and mobile layouts.
- [ ] Update the README and help text when the scope of checks or data sources change.

Recommended next step: investigate revocation checking. It remains the most important functional gap, but requires its own secured networking and validation logic.
