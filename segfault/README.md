# Koffi + Node + OpenSSL segfault reproductions

Two independent native crashes observed while containerizing TLS Inspector
(root `Dockerfile`). Both reproduce with **koffi 3.3.8** calling system
OpenSSL libraries directly — no TLS Inspector code involved.

## Bug 1 — heap corruption on OpenSSL 3.0.x

Repeated native koffi↔libcrypto calls corrupt heap metadata; a later
`free()` aborts with SIGSEGV (exit 139, sometimes reported as
`munmap_chunk(): invalid pointer`). gdb shows glibc `free()` faulting
under `BIO_free` with the koffi trampoline as caller. Reproduces on
**OpenSSL 3.0.x with both Node 22 and Node 24**; never on OpenSSL 3.5.x
(100000 iterations clean).

The trigger is the **volume of native calls**. Garbage collection only
changes where the crash surfaces, not whether it happens.

Reproducers:

- `churn.mjs` — minimal: allocate and free memory BIOs in a loop. No
  files, no certificates, no GC. Crashes within ~1000 iterations
  (5/5 at 5000, default).
- `ca-parse.mjs` — parses the bundled bookworm CA bundle, like TLS
  Inspector's trust store loader does. Crashes during the fourth pass
  region (5/5 across Node 22 and 24).

**No individual certificate causes this.** Every bundled certificate
parses fine on its own, and `churn.mjs` crashes without any certificate.

## Bug 2 — `SSL_new` faults on Node 22 + OpenSSL 3.5

`ssl-new.mjs`: `SSL_CTX_new(TLS_client_method())` returns an apparently
valid pointer; the first `SSL_new(ctx)` call faults inside `X509_up_ref`
with a garbage pointer in `rdi` (gdb; SIGSEGV, exit 139). Reproduces on
**Node 22 + OpenSSL 3.5.x** (7/7 runs); Node 24 with the same libraries
is fine. No `SSL_CTX_ctrl` or other call is needed.

Note: on OpenSSL 3.0.x, `SSL_CTX_new` through koffi returns `NULL`
without setting any error queue entry, on both Node 22 and 24.

## Behavior matrix (Node 22.23.5 / 24.22.3, koffi 3.3.8)

| Base image | OpenSSL | `churn` | `ca-parse` | `ssl-new` |
| --- | --- | --- | --- | --- |
| node:22.23.5-bookworm-slim | 3.0.22 | SIGSEGV 5/5 | SIGSEGV 3/3 | `null`, no error |
| node:24.22.3-bookworm-slim | 3.0.22 | SIGSEGV | SIGSEGV 3/3 | `null`, no error |
| node:22.23.5-trixie-slim | 3.5.9 | ok | ok | SIGSEGV 6/6 |
| node:24.22.3-trixie-slim | 3.5.9 | ok | ok | ok |
| host: Node 26, OpenSSL 4.1 | 4.1.0 | ok | ok | ok |

Exact base-image digests are listed in `Dockerfile`.

## Reproduce

```sh
docker build -t seg-bookworm --build-arg BASE=node:22.23.5-bookworm-slim .
docker build -t seg-trixie   --build-arg BASE=node:22.23.5-trixie-slim .
docker build -t seg-ok       --build-arg BASE=node:24.22.3-trixie-slim .

docker run --rm seg-bookworm node churn.mjs       # SIGSEGV
docker run --rm seg-bookworm node ca-parse.mjs    # SIGSEGV
docker run --rm seg-trixie   node ssl-new.mjs     # SIGSEGV
docker run --rm seg-ok       node ssl-new.mjs     # ok
```

## Files

```
churn.mjs      bug 1, minimal (no certificates, default 5000 iterations)
ca-parse.mjs   bug 1, realistic (parses certs/ca-certificates.bookworm.crt)
ssl-new.mjs    bug 2, deterministic
certs/
  ca-certificates.bookworm.crt  input for ca-parse; sha256 e9c7b63e…43b7
  anf-secure-server-root-ca.pem      bundle entry #4, crash surface point
  actalis-authentication-root-ca.pem bundle entry #5, crash surface point
  accvraiz1-root-ca.pem              bundle entry #1, passing control
```

All three single certificates are self-signed roots (the certificate is
the whole chain) and parse without issues in every combination.

## Consequences for this project

The image in the repository root builds on `node:24.22.3-trixie-slim`,
the lowest combination above that stays green. `package.json` still
declares `engines.node >= 22`, which is not reliably true for this
koffi/OpenSSL usage; it should probably be raised, and the reproducers
are small enough to file upstream (koffi and/or OpenSSL).
