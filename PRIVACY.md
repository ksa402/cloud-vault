# Privacy Policy — Cloud Vault

1. **Zero-Knowledge Vault:** All entry titles, website URLs, usernames, passwords, and notes are encrypted on your Android device before reaching the server. Neither the developer nor the server operator can read them.
2. **No Local Password Caching:** Neither the browser extension nor the Android app stores plaintext or cached vault passwords on disk. Pending saves wait in browser session memory only as ciphertext encrypted for your phone's public key.
3. **No Mandatory Third-Party Account:** Devices authenticate directly to your Cloudflare Worker using hardware/IndexedDB ECDSA P-256 public keys. Optional Passkey recovery uses your device's system password manager end-to-end encrypted.
4. **Metadata Processed by Your Server:** Public keys, device labels you choose, opaque encrypted blobs, random IDs, request timestamps, and IP addresses (stored temporarily for rate limiting and automatically purged by the hourly cleanup trigger).
5. **Zero Telemetry or Tracking:** Cloud Vault contains no analytics, crash-reporting trackers, advertising SDKs, or outbound connections to any third-party service outside the server URL you configure.
