# Cloud Vault — Phone-Anchored Zero-Knowledge Password Manager

[![CI](https://github.com/ksa402/cloud-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/ksa402/cloud-vault/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A **zero-knowledge, phone-anchored password manager** with **no master password to type**, **zero local passwords stored on your computer**, **multi-phone support**, and a **self-hosted $0 Cloudflare Workers + D1 backend**.

Your phone's hardware keystore (`StrongBox` / `TEE` + `BIOMETRIC_STRONG`) is the only key that decrypts your vault. When you sign in on your desktop browser, a compact QR prompt appears right below the login field — scan with your phone, confirm with your fingerprint, and credentials are delivered end-to-end encrypted directly to that exact HTTPS origin and wiped immediately after use.

> **Security Notice:** This project has undergone extensive automated, live-server, and real-browser security testing, but has **not** yet had an independent third-party human security audit. Review [SECURITY.md](SECURITY.md) and verify your recovery method before storing critical accounts.

---

## Architecture

```text
cloud-vault/
├── server/         # Cloudflare Worker + D1 SQLite (ECDSA device auth, CAS commits, long-poll, assetlinks.json)
├── android/        # Native Kotlin + Jetpack Compose app (Android 12+ / API 31+, Keystore/StrongBox, Passkey PRF, Multi-Phone)
├── extension/      # Chrome/Edge MV3 extension (zero local passwords, Envelope Encryption, compact anchored QR autofill)
└── crypto-spec/    # Shared WebCrypto primitives, cross-platform vectors.json, and JS <-> Kotlin interop suite
```

### Security Highlights
- **True Zero-Knowledge Storage:** Cloudflare D1 holds only AES-256-GCM ciphertexts with AAD binding and fixed-bucket padding (`512 / 2048 / 8192 / 32768` bytes) to hide even password lengths. Neither Cloudflare nor the server operator can read websites, usernames, passwords, or notes.
- **Hardware-Signed API Calls:** Every vault mutation requires an ECDSA P-256 signature from a registered phone's hardware key (`AndroidKeyStore`), with ±120s timestamp window, `nonces` replay table (including `/v1/recovery/claim`), per-device & per-IP rate limits, compare-and-set monotonic revisions (`rev = expectRev + 1`), and create-only recovery blobs (`k:passkey:*`, `k:code:*`).
- **No Google Sign-In Dependency for Server Auth:** Stolen email or cloud accounts cannot read, modify, or corrupt your vault.
- **Device Trust Chain & Multi-Phone Support:** Browsers pin the phone keys met in person via an offline 256-bit HMAC secret (`cvpair:2`) and trust additional phones only when cryptographically signed (`cv2|device|...`) by an already-trusted phone. Requests use **Envelope Encryption** to all trusted phones; revoking a lost phone immediately blocks it and rotates the vault key (`VK`).
- **Hardened Browser Autofill (MV3):**
  - Refuses iframes, non-HTTPS pages, and CSP-sandboxed origins (`window.origin === 'null'`).
  - Strict exact `scheme + hostname + port` verification across `form[action]`, `formaction`, `input[type=image]`, `<base href>`, and explicit `GET` submissions.
  - Visibility, text-rendering, same-form, and `elementFromPoint` occlusion checks.
  - Closed Shadow DOM with random tag name and `IntersectionObserver v2` clickjacking guard (500ms arming + re-arm on move + `isTrusted` enforcement).
  - Compact anchored prompt right below the login field, toolbar warning badge (`!`) whenever unpaired or revoked, and persistent per-site mute with 1-click re-enable.
- **Three-Layer Vault Recovery:**
  1. **Second Linked Phone** (QR link via `cvlink:1`)
  2. **Synced Passkey (`WebAuthn PRF`)** via your platform password manager (bound to `/.well-known/assetlinks.json` on your Worker domain, verified end-to-end including multi-rotation recovery)
  3. **Optional 34-character Emergency Key** (Crockford Base32 160-bit + 10-bit checksum, available in Settings)

---

## Self-Hosting on Cloudflare ($0 Free Tier)

No credit card is required. Cloudflare's free Workers + D1 limits easily cover personal and family use.

### 1. Deploy the Server
1. Create a free Cloudflare account at [dash.cloudflare.com](https://dash.cloudflare.com) (use an email + strong password + 2FA independent of your Google account).
2. Install dependencies and copy the config template:
   ```bash
   cd server
   npm install
   cp wrangler.example.jsonc wrangler.jsonc
   ```
3. Log in to Wrangler and create your D1 database:
   ```bash
   npx wrangler login
   npx wrangler d1 create cloud-vault
   ```
   Paste the returned `database_id` into `server/wrangler.jsonc`.
4. `ANDROID_CERT_SHA256` in `server/wrangler.example.jsonc` is **already pre-filled** for the official APK from [GitHub Releases](https://github.com/ksa402/cloud-vault/releases) — leave it as-is. *(Only change it if you build and sign your own APK from source.)*
5. Apply the SQL schema migration remotely:
   ```bash
   npx wrangler d1 migrations apply cloud-vault --remote
   ```
6. Set your **one-time Setup Code (`SETUP_TOKEN`)** so nobody else can claim your empty server before you:
   ```bash
   npx wrangler secret put SETUP_TOKEN
   ```
   Choose a strong code such as `ABCD-1234-EFGH-5678`.
7. Deploy your Worker:
   ```bash
   npx wrangler deploy
   ```
   Copy your deployed URL (`https://cloud-vault.<your-subdomain>.workers.dev`).

> **Custom Domain Tip:** Passkeys (`WebAuthn PRF`) are permanently bound to your server's hostname (`rpId`). `*.workers.dev` is great for personal use/testing; attach a permanent custom domain before inviting external users.

### 2. Understanding `SETUP_TOKEN` (Setup Code)
| Action | Enter `SETUP_TOKEN`? |
|---|---|
| Creating your **very first vault** on an empty personal server (Android app) | **Yes** |
| Restoring an existing vault (Passkey or Emergency Key) | **No — leave blank** |
| Linking a second phone | **No — leave blank** |
| Setting up the browser extension | **No — never needed** |

Once your first vault is created, the server automatically locks itself (`409 already_set_up`) and refuses any second vault even if someone knows the token.

---

## Installing or Building the Clients

### Quick Install (Recommended)
Download the pre-built production release directly from [GitHub Releases](https://github.com/ksa402/cloud-vault/releases/latest):
- **Android:** Install `cloud-vault-android-v*.apk` on Android 12+ (fingerprint enabled) → enter your Worker URL + one-time `SETUP_TOKEN` → create your vault.
- **Chrome / Edge Extension:** Unzip `cloud-vault-extension-v*.zip` → open `chrome://extensions` → enable **Developer mode** → **Load unpacked** → select the unzipped folder → enter your Worker URL → click **Connect phone** and scan the QR code.

### Updates
The Android app checks this repository's latest release when it opens, shows a banner when there is a newer version, and installs it after you approve. It refuses files that are not signed with the same key as the installed app. The extension is loaded manually, so update it by replacing its folder and pressing **Reload**.

For a release: raise `versionCode` and `versionName`, sign with the same key, tag it `vX.Y.Z`, and attach `cloud-vault-android-vX.Y.Z.apk`. The names must match or the app will not see it.

### Building Android from Source (Android 12+ / API 31+)
Requires JDK 21 and Android SDK (API 35).
```bash
cd android
./gradlew assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```
*(If you build and sign your own APK, replace `ANDROID_CERT_SHA256` in `server/wrangler.jsonc` with your signing certificate's SHA-256 fingerprint.)*

On first launch, both the Android app and the browser extension include a built-in step-by-step Cloudflare & Setup Code guide.

### Loading the Extension from Source (Development)
1. Open `chrome://extensions` (or `edge://extensions`) and enable **Developer mode**.
2. Click **Load unpacked** and select the `extension/` folder.
3. Click the Cloud Vault icon in the toolbar (it shows a red `!` badge until paired), enter your Worker URL, click **Connect phone**, and scan the QR code from your Android app.

> **Note:** The pre-packaged ZIP in GitHub Releases already has `http://127.0.0.1/*` and `http://localhost/*` removed for production use. The source `extension/manifest.json` keeps them only for running `browser.e2e.mjs` locally.

---

## Test Suites

All cryptographic primitives, server invariants, extension protocol logic, and real-browser flows are covered by automated tests:

```bash
# 1. Shared crypto vectors & adversarial tampering tests (9/9)
node crypto-spec/tests/crypto.test.mjs

# 2. Cloudflare Worker + D1 security, CAS, replay & cleanup tests (11/11)
node server/test/server.test.mjs

# 3. Extension protocol engine against real server code (10/10)
node extension/tests/engine.test.mjs

# 4. Cross-platform JS <-> Kotlin cryptographic interop
node crypto-spec/interop/check-kotlin.mjs

# 5. Real Microsoft Edge browser end-to-end tests (25/25)
node extension/tests/browser.e2e.mjs

# 6. Android Kotlin JVM unit tests
cd android && ./gradlew testDebugUnitTest --no-daemon
```

---

## Security & Privacy
- Read [SECURITY.md](SECURITY.md) for the full threat model, invariants, and honest limitations.
- Read [PRIVACY.md](PRIVACY.md) for the zero-telemetry privacy policy.
- Found a vulnerability? Please report it privately via GitHub's **Security → Report a vulnerability** button rather than opening a public issue.

## License
Released under the [MIT License](LICENSE).
