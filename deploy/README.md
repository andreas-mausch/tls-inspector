# Deployment

How this project is kept live in production. No secrets or host
addresses are recorded here; the SSH target and domain are known to the
operators.

## Architecture

```
Internet
   │  HTTPS 443 (Let's Encrypt, auto-renewed)  /  HTTP 80 (→ 308 redirect)
   ▼
┌────────────────────────────┐     ┌─────────────────────────────┐
│ caddy (Docker)             │     │ tls-inspector (Docker)      │
│ - TLS termination          │ web │ - node server.js, port 3000 │
│ - rate limit: 20 req/min   ├─────┤ - bound to 127.0.0.1 only   │
│   per IP on /api/check     │     │   on the host               │
│ - image: tls-inspector-    │     │ - image: tls-inspector      │
│   proxy (Caddy + module)   │     │                             │
└────────────────────────────┘     └─────────────────────────────┘
```

The application container is intentionally not reachable from the
internet except through Caddy. Both containers are joined to the
user-defined Docker network `web` so Caddy can resolve `tls-inspector`
by container name.

## Server layout

| Path / name | Purpose |
|---|---|
| `/opt/tls-inspector` | Source checkout (no `node_modules`, no `.git`) |
| `/etc/caddy/Caddyfile` | Live proxy config — copy of `deploy/Caddyfile` |
| `/etc/caddy/caddy.env` | `SITE_ADDRESS=<hostname>` — the only place the site hostname is recorded on the server; never committed |
| `deploy/Caddyfile` | Source of truth for the proxy config (hostname-free template, expanded via `{$SITE_ADDRESS}`) |
| `deploy/Dockerfile.caddy` | Caddy build with the `mholt/caddy-ratelimit` module |
| Containers `tls-inspector`, `caddy` | Both `restart: unless-stopped` |
| Volumes `caddy_data`, `caddy_config` | Persist certificates across container rebuilds |

## First-time setup

Run on the server (Docker required; the app image bundles everything
else, see the main `Dockerfile`):

```sh
mkdir -p /opt/tls-inspector /etc/caddy
echo 'SITE_ADDRESS=<your hostname>' > /etc/caddy/caddy.env
# Copy the repo contents (without node_modules and .git) to /opt/tls-inspector, then:
docker network create web
cd /opt/tls-inspector
docker build -t tls-inspector .
docker run -d --name tls-inspector --restart unless-stopped \
  -p 127.0.0.1:3000:3000 --network web tls-inspector
cp deploy/Caddyfile /etc/caddy/Caddyfile
docker build -f deploy/Dockerfile.caddy -t tls-inspector-proxy .
docker run -d --name caddy --restart unless-stopped \
  -p 80:80 -p 443:443 --env-file /etc/caddy/caddy.env \
  -v caddy_data:/data -v caddy_config:/config \
  -v /etc/caddy/Caddyfile:/etc/caddy/Caddyfile:ro \
  --network web tls-inspector-proxy
```

Let's Encrypt needs ports 80 and 443 reachable and the DNS record of the
site hostname pointing at the server. Caddy requests and renews the
certificate automatically.

## Redeploy

App changes (build context excludes `.git`, `node_modules` and `.opencode`):

```sh
tar -C . --exclude=node_modules --exclude=.git --exclude=.opencode -cz . \
  | ssh <server> 'tar -C /opt/tls-inspector -xz && cd /opt/tls-inspector \
  && docker build -q -t tls-inspector . \
  && docker rm -f tls-inspector \
  && docker run -d --name tls-inspector --restart unless-stopped -p 127.0.0.1:3000:3000 --network web tls-inspector'
```

Proxy changes (Caddyfile or `deploy/Dockerfile.caddy` modified):

```sh
tar -C . --exclude=node_modules --exclude=.git --exclude=.opencode -cz . \
  | ssh <server> 'tar -C /opt/tls-inspector -xz && cd /opt/tls-inspector \
  && cp deploy/Caddyfile /etc/caddy/Caddyfile \
  && docker build -q -f deploy/Dockerfile.caddy -t tls-inspector-proxy . \
  && docker rm -f caddy \
  && docker run -d --name caddy --restart unless-stopped -p 80:80 -p 443:443 \
  --env-file /etc/caddy/caddy.env \
  -v caddy_data:/data -v caddy_config:/config \
  -v /etc/caddy/Caddyfile:/etc/caddy/Caddyfile:ro --network web tls-inspector-proxy'
```

## Rate limiting

The application server itself performs no rate limiting. Enforcement
lives in `deploy/Caddyfile`: per client IP, a maximum of 20 inspections
per minute on `/api/check` (sliding window, excess requests receive
HTTP 429 with a `Retry-After` header). Static assets are not limited.
The frontend maps HTTP 429 to the `error_RATE_LIMITED` message.

Note: an earlier in-process limit additionally capped concurrency at 8
simultaneous inspections. That cap is gone; the per-IP request rate is
the enforcement point. Caddy's per-IP key is derived from the true
connection, so proxying does not collapse all clients into one bucket.

## Operations

```sh
docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
docker logs -f tls-inspector      # application
docker logs -f caddy              # proxy, TLS and 429 events
docker inspect -f '{{.State.Health.Status}}' tls-inspector
```

The app image includes a container healthcheck against `/` on port 3000.

## Security notes

The application has **no authentication** — anyone who can reach the
domain can run TLS inspections from this server, limited only by the
rate limit above. Private-network targets are blocked by the
application itself. Review the security notes in the main README before
changing this setup.

Caddy sends `Strict-Transport-Security: max-age=31536000` on all HTTPS
responses (Caddy does not add this header on its own; see
`deploy/Caddyfile`). `includeSubDomains` and `preload` are deliberately
omitted — they would force every service under the same DNS zone onto
HTTPS.
