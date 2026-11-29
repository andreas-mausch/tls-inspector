# TLS Inspector

Inspect TLS certificates and connection details from your browser or
terminal. View certificate chains, identity information and trust checks
in a Windows 2000-inspired web interface or a compact CLI.

This is a small experimental project I built for fun and exploration,
not a production-ready security tool.

For production certificate and PKI workflows, consider
[Smallstep's step CLI](https://smallstep.com/docs/step-cli/).

![TLS Inspector showing successful certificate checks for github.com](docs/screenshots/github-com.webp)

## Features

- Check hostname matches, certificate validity and trust.
- Explore certificate chains, issuers, domain names, fingerprints and keys.
- See DV/OV/EV identity validation and negotiated TLS connection details.
- Export individual certificates or the server-sent chain as PEM.

## Getting started

Requires **Node.js ≥ 22**, **OpenSSL 3 shared libraries** and a **PEM CA
bundle**. Only Linux has been tested; its standard OpenSSL library paths
and `/etc/ssl/certs/ca-certificates.crt` are used by default. On macOS or
Windows, supply the libraries and CA bundle explicitly (see configuration
below). Installing the npm dependencies does not install OpenSSL.

From the project directory:

```sh
npm ci
npm start
```

Open **http://127.0.0.1:3000**, enter a domain such as `github.com`, and
select **Inspect**. You can also paste an HTTP/HTTPS URL or specify a port,
such as `example.com:8443`.

### Docker

Alternatively, run the web UI in a container. The image includes the OpenSSL 3
libraries and a CA bundle, so no host dependencies are needed:

```sh
docker compose up --build
# or
docker build -t tls-inspector .
docker run --rm -p 127.0.0.1:3000:3000 tls-inspector
```

Then open **http://127.0.0.1:3000**. Configuration environment variables such
as `TLS_CA_FILE` can be passed to `docker run -e` or set in
`docker-compose.yml`. The compose file binds the port to localhost only; do
not expose this experimental server publicly.

## CLI

No running web server is needed:

```sh
node cli.js github.com
node cli.js example.com:8443 --lang en --verbose
node cli.js github.com --json
node cli.js github.com --export-chain github-chain.pem
node cli.js github.com --export-leaf github.pem
node cli.js nas.local:8443 --allow-private
node cli.js --help
```

![TLS Inspector CLI output excerpt showing successful certificate checks for github.com](docs/screenshots/github-com-cli.webp)

*CLI output excerpt (English); omitted certificate details are marked in
the image.*

- `--lang de|en`: output language (default: German).
- `--verbose`: additional certificate details; `--json`: machine-readable output.
- `--no-color` or `NO_COLOR`: disable terminal colors. Expiry within 14
  days is yellow; expired dates and failed checks are red.
- `--allow-private`: allow local domains, `localhost` and IP targets.
  Private targets are blocked by default and always blocked in the web UI.
- PEM exports never overwrite existing files. Chain exports contain only
  certificates sent by the server, not locally added certificates.

Exit codes: **0** = certificate checks passed, **1** = certificate checks
failed, **2** = input, network or export error. An upcoming-expiry warning
alone does not fail the checks.

## Configuration

Set `PORT` and `HOST` to change the web server's port and bind address.
Use `TLS_CA_FILE` for a custom PEM CA bundle, including internal CAs.
`OPENSSL_SSL_LIBRARY` and `OPENSSL_CRYPTO_LIBRARY` specify explicit paths
to the OpenSSL 3 shared libraries.

## What the result does not tell you

- Revocation (OCSP/CRL) and Certificate Transparency are **not checked**.
- This is a single TLS connection, not a complete security scan. TLS 1.2
  or newer is required; not every IPv4/IPv6 endpoint is checked separately.
- Trust follows the configured CA bundle and may differ from your browser.
  Locally added certificates and the successfully validated path are shown
  separately from the server-sent chain.
- Passing checks do not establish that a website is safe or legitimate.
  Invalid certificates can still be inspected to understand the problems.

Run locally. Do not expose this experimental server publicly without
additional authentication, access limits and outbound network restrictions.
For the production setup (Caddy with TLS and rate limiting) and redeploy
commands, see [deploy/README.md](deploy/README.md).

## Tests and roadmap

Run `npm test`. For browser checks, install Chromium with
`npx playwright install chromium`, then run `npm run test:browser`.
Planned improvements are listed in [TODO.md](TODO.md).

## License

Licensed under the [MIT License](LICENSE).
