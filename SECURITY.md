# Security Policy — Cloud Vault

## Supported Versions

| Version | Supported |
| --- | --- |
| `main` (v1.x) | Yes |

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities. Use GitHub's **Security → Report a vulnerability** (Private Vulnerability Reporting) feature on this repository so we can verify and patch the issue responsibly before disclosure.

## Security Model
- **Client-side End-to-End Encryption:** Every vault record, manifest index, save request, and CSV import is encrypted client-side with AES-256-GCM + structured AAD + fixed-bucket padding (`512 / 2048 / 8192 / 32768` bytes) before leaving the device.
- **Hardware-Anchored Phones:** The 256-bit Vault Key (`VK`) is wrapped at rest by Android Keystore (`StrongBox` with hardware `TEE` fallback) enforcing `BIOMETRIC_STRONG` + `CryptoObject` per use (`0s` timeout) and permanent invalidation on new biometric enrollment (`setInvalidatedByBiometricEnrollment(true)`).
- **Device Certificate Chain:** Browsers pin the phone public keys met in person via an offline 256-bit HMAC secret (`cvpair:2`) and trust additional phones only when cryptographically vouched (`cv2|device|...`) by an already-trusted phone. A malicious server cannot inject fake phones.
- **Server-Enforced Invariants:** ECDSA P-256 signed API calls with ±120s timestamp window and `nonces` replay table (including `/v1/vaults` and `/v1/recovery/claim`), per-device & per-IP rate limits with automated window cleanup, compare-and-set monotonic revisions (`rev = expectRev + 1`), create-only recovery key blobs (`k:*`), and atomic protection against deleting the index or last active phone.
- **Browser Extension Hardening:** Top-level HTTPS only, refuses CSP-sandboxed origins, strict exact-origin form target checks (`action`, `formaction`, `input[type=image]`, `<base>`, explicit `GET`), visibility/occlusion checks, closed Shadow DOM with random tag name, and `IntersectionObserver v2` clickjacking guard.

## Honest Limitations
1. **No Independent Third-Party Audit Yet:** Reviews so far have been conducted internally and with automated/AI-assisted security audits, not an independent human cryptography firm.
2. **Compromised PC / Endpoint Malware:** Malware on the desktop can read credentials the moment they are filled into the webpage or hijack active website sessions.
3. **Multi-Account Site Fill:** When a site has multiple saved accounts, scanning the QR delivers matching accounts for that exact origin to the extension's volatile memory (up to 60s) so you can pick without showing site names on the phone.
4. **Malicious Updates:** A compromised build of the Android app or browser extension could exfiltrate credentials during unlock or fill.
5. **Server Metadata & Availability:** The server operator observes request timestamps, IP addresses (for rate limiting), device counts, and opaque padded blob sizes, and controls server availability (Cloudflare D1 offers 7-day Time Travel recovery).
6. **Total Recovery Loss:** Losing all linked phones, Passkey access (Google account or old screen lock), and any optional written emergency key permanently locks the vault.
7. **Passkey Domain Binding:** Changing the server's hostname invalidates existing Passkeys (`rpId` mismatch).
