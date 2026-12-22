# photobeam-certs

Gives each PhotoBeam device (iOS 6) a publicly trusted certificate, Plex-style, with nothing for the user to do.
The device posts a CSR for `<id>.pb.marcusisthebest.org` with its Wi-Fi IP, signed by the CSR's key. The service
points that name's A record at the IP (Cloudflare, TTL 60, DNS only) and gets a Let's Encrypt certificate for the
CSR with lego (DNS-01). The private key never leaves the device. Devices reach it over plain HTTP at
`http://pb.marcusisthebest.org` (NPM proxy to the server on port 8106); iOS 6 can't do TLS with NPM.

- Stack: `<Dockge stacks folder>/photobeam-certs`, container `photobeam-certs`, image `photobeam-certs:local`
  (python 3.13 slim + lego v4.35.2), host network, port 8106, uid 10106.
- Data: `./data` = lego account (`lego/`), certificate cache (`certs/`), name-to-key bindings (`bindings.json`),
  rate limits (`limits.json`). Deleting a name from `bindings.json` frees it for a new key.
- Deploy or update: `sh deploy.sh`. Tests: `sh deploy.sh test`. Logs: one line per request, no secrets.

## API

- `GET /v1/health` -> `{"ok":true,"token":bool,"staging":bool}`
- `POST /v1/cert` with `{"csr":"<base64 DER>","ip":"10.11.3.252","ts":<unix>,"sig":"<base64>"}`;
  `sig` = RSA PKCS#1 v1.5 SHA-256 over `photobeam-cert|<name>|<ip>|<ts>` with the CSR key.
  200 -> `{"name":..,"chain":"<PEM leaf + intermediate>","notAfter":<unix>}`.
  Errors -> `{"error":"..","retry":bool,"retryAfter":s}` (+ `Retry-After` header): 400 bad request, 403 bad sig,
  409 name belongs to another key, 413 body over 16 KB, 429 rate limit, 502 Cloudflare or lego failed,
  503 no Cloudflare token, 202 `"pending":true` when issuing takes longer than 140 s (ask again).
- A cached certificate is returned while it has more than 30 days left; after that the next request renews it.
- Limits: 30 requests per client IP per hour; 3 new certificates per name and 30 overall per 7 days;
  a name waits 15 min after a failed lego run.

## Settings (`.env`, edit in Dockge)

- `CLOUDFLARE_DNS_API_TOKEN`: Cloudflare token, Zone DNS Edit + Zone Read on marcusisthebest.org only.
  Empty = every certificate request gets 503.
- `ACME_STAGING`: 1 = Let's Encrypt staging (untrusted test certificates), 0 = real ones. Default 1.
- `TRUSTED_PROXIES`: peers whose X-Forwarded-For is used for the per-IP limit.
  Default `127.0.0.1/32,172.16.4.0/24` (host/Tailscale and the NPM container).

## Rotating the token

1. Cloudflare: My Profile > API Tokens > the photobeam-certs token > Roll (or make a new one the same way).
2. Dockge: photobeam-certs > Edit > `.env` box: replace the value after `CLOUDFLARE_DNS_API_TOKEN=`.
3. Save, then Deploy (recreates the container). Check `/v1/health` shows `"token":true`.
4. Delete the old token in Cloudflare if you made a new one.
