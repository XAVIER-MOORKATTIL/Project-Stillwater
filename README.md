# Project Stillwater

**Verifiable Glass Vault · Client-Side Zero-Knowledge**

A thin zero-trust HTTP API and browser client pairing client-side encrypted storage, an append-only tamper-evident audit ledger, and a live in-browser wire inspector (**Live Wire Glass**).

* **Live Deployment:** https://project-stillwater.onrender.com (Render free Docker Blueprint, tag `v0.1.1`)
* **Repository:** https://github.com/XAVIER-MOORKATTIL/Project-Stillwater (`master`)

## Architecture & Core Features

* **Client-Side Zero-Knowledge Vault:** Account passwords authenticate server sessions only (12+ chars) and stay separate from the vault master passphrase. Passphrases never leave the browser; Argon2id runs client-side in a WebAssembly worker, and AES-GCM envelopes are unwrapped exclusively in browser RAM.
* **Ledger Chain & Witness Simulator:** Appends Ed25519-signed events to a canonical RFC 8785 SHA-256 hash chain (e.g., `stillwater-audit-log`), verified by the server on submit and pinned monotonically in `localStorage` across reloads. Includes built-in tamper simulation controls (**Simulate Truncated Tail**, **Simulate Payload Tamper**, **Simulate Head Hash Swap**, and **Reset to Verified Chain**).
* **Live Wire Glass:** Inspects outbound and inbound HTTP exchanges live in the UI, confirming auth credentials are `[REDACTED]` and tracking `0 leaked secrets · 0 forbidden keys`.
* **Thin Zero-Trust API:** Node.js 24 backend backed by MongoDB Atlas (`stillwater_prod` in production), built as a multi-stage `node:24-slim` container with zero MongoDB `_id` leakage on ledger responses.

## Security Model

| Layer | Control |
| --- | --- |
| **Password Hashing** | OWASP versioned `scrypt` (`N=32768, r=8, p=3`, `maxmem: 64 MiB`) |
| **Session Cookies** | `stillwater_session` — `HttpOnly`, `Secure`, `SameSite=Strict`, `HostOnly`, `Path=/`, 24-hour expiry |
| **Origin / CSRF** | Exact `Origin` and `Sec-Fetch-Site` validation; cross-origin writes rejected with `403` |
| **Auth Isolation** | Spoofed identity headers (e.g., `x-owner-id`) are ignored; unauthenticated `/api/vault` returns `401` |
| **Rate Limiting** | In-memory `RateLimiter` with max-keys eviction |
| **Error Handling** | Unconditional `500` error scrubbing |
| **Browser Headers** | `Strict-Transport-Security: max-age=31536000; includeSubDomains`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `X-Frame-Options: DENY`, `Permissions-Policy: camera=(), microphone=(), geolocation=()` |
| **CSP** | `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'` |
| **Health Probe** | `GET /healthz` pings MongoDB Atlas and returns `200 {"status":"ok"}` |

## Repository Structure

```text
Dockerfile                 # Multi-stage node:24-slim build and non-root runtime
render.yaml                # Render Docker Blueprint (plan: free, /healthz)
scripts/build-client.mjs   # Client bundle build script
src/server/index.ts        # HTTP server entrypoint (reads HOST and PORT)
src/server/app.ts          # API routes, auth, origin checks, and security headers
public/                    # Static client assets and built bundle
.env.example               # Required environment variable template
```

## Confirmed API Endpoints

* `GET /healthz` — Readiness/liveness check (verifies MongoDB connectivity)
* `POST /api/auth/register` — Register an account and issue `stillwater_session`
* `POST /api/auth/login` — Authenticate and issue `stillwater_session`
* `GET /api/auth/session` — Check the active session (`401` when signed out)
* `POST /api/auth/logout` — Revoke session cookie
* `GET /api/vault` — Fetch encrypted vault envelopes for the authenticated user
* `GET /api/ledger/:ledgerId/events` — Fetch ledger events (no `_id` exposed)

*(Vault creation and signed ledger append actions are handled directly through the authenticated workspace UI.)*

## Environment Variables

Never commit `.env` or real database credentials to Git.

| Variable | Description | Production (`render.yaml`) |
| --- | --- | --- |
| `MONGODB_URI` | MongoDB Atlas connection string (`mongodb+srv://...`); URL-encode special password characters | `sync: false` (set in Render Dashboard) |
| `MONGODB_DB_NAME` | Target database name (keep dev/test isolated from production) | `stillwater_prod` |
| `ALLOWED_ORIGINS` | Exact allowed HTTPS origin, **no trailing slash** (if blank, derived from `Host` + `X-Forwarded-Proto`) | `sync: false` (pin to Render URL) |
| `NODE_ENV` | Runtime mode | `production` |
| `HOST` | Bind address | `0.0.0.0` |
| `PORT` | Listening port | Leave unset (injected by Render, e.g. `10000`) |
| `TRUST_PROXY` | Trust reverse-proxy TLS headers (`X-Forwarded-Proto`) | `"true"` |

## Local Setup & Docker

1. Install dependencies and build the client bundle:
   ```bash
   npm ci
   npm run build:client
   ```
2. Copy `.env.example` to `.env` and fill in your **development** MongoDB URI and a separate database name (do not point local tests at `stillwater_prod`). Check `package.json` for local start, typecheck, and test scripts.
3. Or build and run via Docker:
   ```bash
   docker build -t project-stillwater .
   docker run --rm -p 10000:10000 --env-file .env project-stillwater
   ```

## Render Blueprint Deployment

1. **MongoDB Atlas:** Create a least-privilege database user with `readWrite` access scoped solely to `stillwater_prod`. Under **Network Access**, allow your Render service's outbound CIDR IP ranges (found in the Render Dashboard under your service's **Connect → Outbound** tab).
2. **Render Blueprint:** Connect this repository (`master`) via **New → Blueprint**. `render.yaml` provisions a `plan: free` Docker web service with `/healthz` health checks.
3. **Secrets & Origin:** Set `MONGODB_URI` during creation, leave `PORT` unset, and pin `ALLOWED_ORIGINS` to your exact `https://<service>.onrender.com` URL (no trailing slash).

## Live Smoke Checks (PowerShell)

```powershell
$url = '[https://project-stillwater.onrender.com](https://project-stillwater.onrender.com)'

# Liveness & security headers
$health = Invoke-WebRequest -Uri "$url/healthz" -UseBasicParsing
$health.StatusCode; $health.Content
$health.Headers['Strict-Transport-Security']
$health.Headers['X-Content-Type-Options']
$health.Headers['Referrer-Policy']

# Cross-origin write blocked (expect 403)
try {
  Invoke-WebRequest -Uri "$url/api/auth/login" -Method POST -ContentType 'application/json' `
    -Headers @{ Origin = '[https://evil.example](https://evil.example)' } -Body '{"ownerId":"x","authPassword":"y"}' -UseBasicParsing | Out-Null
} catch { $_.Exception.Response.StatusCode.value__ }

# Spoofed identity header rejected (expect 401)
try {
  Invoke-WebRequest -Uri "$url/api/vault" -Headers @{ 'x-owner-id' = 'admin' } -UseBasicParsing | Out-Null
} catch { $_.Exception.Response.StatusCode.value__ }
```

## Operational Notes

* **Free-tier sleep & sizing:** Render's `free` web service runs with 0.1 CPU / 512 MB RAM, shares 750 free instance hours per workspace per month, spins down after 15 minutes idle, and wakes in roughly a minute.
* **`scrypt` memory footprint:** `N=32768, r=8, p=3` uses ~32 MiB RAM per concurrent password hash—well within 512 MB for single-user or light traffic, though bursts of simultaneous logins should be sized accordingly.
* **Single-instance rate limiting:** `RateLimiter` state is held in memory (`WEB_CONCURRENCY=1`). Restarts reset counters; move rate-limit buckets to Redis or MongoDB TTL collections before scaling horizontally.
* **Ledger immutability:** Events appended to `stillwater-audit-log` are chained and intended to be append-only.
