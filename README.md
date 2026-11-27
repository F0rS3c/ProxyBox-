# ProxyBox

A self-hosted Node.js HTTP/S MITM intercepting web security proxy with an interactive browser UI — built from scratch with Node's built-in `http`, `https`, `net`, `tls`, and `zlib` modules plus `express` and `node-forge`.

- **UI & API:** `http://127.0.0.1:3004` (configurable via `PORT`)
- **HTTP/HTTPS/WS Proxy:** `127.0.0.1:8080` (configurable via `PROXY_PORT`)

> **Warning:** Only intercept and test traffic for sites you own or have explicit permission to test. Intercepting someone else's traffic without permission is illegal. Respect bug bounty program scope.
>
> **CA Private Key Security:** On first run, ProxyBox generates a local root CA in `./certs/` (`ca.crt` and `ca.key`). The CA private key (`./certs/ca.key`) never leaves your machine and must be kept private — anyone holding it can decrypt your traffic.

## Features

- **Proxy & HTTP History:** Plain HTTP forwarding, HTTPS `CONNECT` + MITM with dynamically signed leaf certificates, live Server-Sent Events (SSE) traffic feed, filters (host, method, status, search), Pretty/Raw/Hex request & response viewer, Copy as cURL / Raw HTTP, and **HAR 1.2 export** (`/api/history/export/har`).
- **Scope Allowlist:** Empty by default. Only enabled hosts/wildcards (`example.com`, `*.target.com`) are decrypted and logged; out-of-scope hosts tunnel through untouched.
- **Intercept:** Hold, edit (method, path, headers, body), Forward, or Drop live scoped requests (and optional responses) behind a per-run permission confirmation checkbox.
- **Repeater:** Multi-tab request editor with real server-side execution and side-by-side **Compare** line diff across tabs.
- **Intruder (Sniper):** Position markers (`§...§`), built-in payload lists (`numbers-20`, `numbers-100`, `common-strings`, `sqli-canary`, `xss-canary`, custom), configurable delay (default `300ms`), and baseline status/length diff highlighting.
- **Match & Replace & Sitemap:** Regex rules on request/response headers, body, or URL, plus an auto-built `host → paths` Sitemap tree.
- **Scanner (BountyBox-Compatible Templates):** 20 JSON templates in `templates/` (reflected XSS canary, SQLi error probe, open redirect, CORS, missing security headers, exposed `.env`/`.git`/backups/diagnostics).
- **Passive Checks & Findings:** Automatic security header scoring (`0–100` + grade), cookie flag checks (`Secure`, `HttpOnly`, `SameSite`), sensitive keyword location detection (without storing secret values), plain-HTTP login form detection, and **JSON / Markdown report exports**.
- **WebSocket Capture & Host Notes:** Captures `client->server` and `server->client` WebSocket text/binary frames (plus `101 Switching Protocols` handshakes in History), supports message replay, and stores per-host Markdown notes.

## Quickstart

1. **Install dependencies:**
   ```bash
   npm install
   ```
2. **Start ProxyBox:**
   ```bash
   npm start
   ```
   Open [http://127.0.0.1:3004](http://127.0.0.1:3004) in your browser.
3. **Install the local CA & configure your browser proxy:**
   - Download `proxybox-ca.crt` from the **Local Root CA Setup** card in the UI and install it in your browser's Trusted Root Certification Authorities store.
   - Point your browser's HTTP/HTTPS proxy to `127.0.0.1:8080`.
   - Add your authorized target host(s) to **Scope** in the UI.
