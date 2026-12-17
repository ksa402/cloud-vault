# Cloud Vault server

A Cloudflare Worker with a D1 (SQLite) database. It keeps ciphertext and public keys and relays
requests between your browser and your phones. **It holds no key that decrypts anything.**

## What it enforces

| | |
|---|---|
| Who may change the vault | Only its phones. Every call is signed with a key kept in the phone's hardware. A stolen e-mail or cloud account is not enough. |
| Browsers | May post requests and read their own answers. They cannot read or change the vault. |
| Overwrites | Compare-and-set, one revision at a time, all-or-nothing commits. |
| Ways back into the vault | Wrapped keys are create-only. Recovery needs a proof only the passkey or the written key produces. |
| Replays, abuse | Signed timestamp + nonce, rate limits, hourly clean-up. |

What it does **not** protect against: whoever controls the Cloudflare account can delete the data
(not read it). Clients still verify every signature and revision themselves.

## Run the tests (no account needed)

```
node --test test/server.test.mjs
```

## Deploy your own

```
npx wrangler login
npm run deploy
npx wrangler secret put SETUP_TOKEN    # personal server: a long random code
```

Set `ANDROID_CERT_SHA256` in `wrangler.jsonc` to the certificate of the Android app you install.
Use a Cloudflare login that is **not** "Sign in with Google" for the same Google account, with
two-step verification, so that one stolen account does not give access to everything.

## API (all JSON)

Signed calls carry `x-cv-device`, `x-cv-time`, `x-cv-nonce` and `x-cv-sig`, an ECDSA P-256 raw
signature over `cv1|api|METHOD|PATH?QUERY|TIME|NONCE|base64url(SHA-256(body))`.

| Call | Who |
|---|---|
| `POST /v1/vaults` | a new phone (signs with the key it registers) |
| `GET /v1/devices`, `POST /v1/devices`, `POST /v1/devices/:id/revoke` | devices / phones |
| `GET /v1/blobs?names=`, `GET /v1/keys`, `POST /v1/blobs/commit` | phones |
| `POST /v1/requests`, `GET /v1/requests/:id?wait`, `DELETE /v1/requests/:id` | browsers |
| `GET /v1/requests/:id`, `POST /v1/requests/:id/answer` | phones |
| `PUT /v1/pairings/:id`, `GET /v1/pairings/:id?wait` | anyone with the QR |
| `POST /v1/pairings/:id/answer` | phones |
| `POST /v1/recovery/find`, `POST /v1/recovery/claim` | a new phone with the recovery proof |
| `GET /.well-known/assetlinks.json`, `GET /v1/info` | public |
