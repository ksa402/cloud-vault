-- Cloud Vault server: everything here is either public key material, ciphertext, or bookkeeping.
-- Nothing in this database can decrypt anything.

CREATE TABLE vaults (
  id          TEXT PRIMARY KEY,           -- 32 hex chars, random
  created_at  INTEGER NOT NULL
);

-- Phones and browsers. A vault is owned by its phones; browsers can only post requests.
CREATE TABLE devices (
  id          TEXT PRIMARY KEY,           -- base64url(SHA-256(signPub))[0..22]
  vault_id    TEXT NOT NULL REFERENCES vaults(id),
  kind        TEXT NOT NULL CHECK (kind IN ('phone', 'browser')),
  sign_pub    TEXT NOT NULL,              -- SPKI, base64url (ECDSA P-256)
  ecdh_pub    TEXT NOT NULL,              -- SPKI, base64url (ECDH P-256)
  label       TEXT NOT NULL,
  cert        TEXT NOT NULL,              -- signature by the phone that added it (checked by clients)
  added_by    TEXT,                       -- device id, NULL for the first phone
  status      TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
  created_at  INTEGER NOT NULL
);
CREATE INDEX devices_vault ON devices(vault_id);

-- Encrypted blobs: the index ("index"), records ("e:<id>") and wrapped vault keys ("k:...").
CREATE TABLE blobs (
  vault_id    TEXT NOT NULL REFERENCES vaults(id),
  name        TEXT NOT NULL,
  rev         INTEGER NOT NULL,
  data        TEXT NOT NULL,              -- base64url ciphertext
  proof_hash  TEXT,                       -- k:* only: SHA-256 of the recovery proof, base64url
  updated_at  INTEGER NOT NULL,
  PRIMARY KEY (vault_id, name)
);
CREATE INDEX blobs_proof ON blobs(proof_hash) WHERE proof_hash IS NOT NULL;

-- Compare-and-set guard: a failed expectation inserts 0 and aborts the whole batch.
CREATE TABLE guard (ok INTEGER NOT NULL CHECK (ok = 1));

-- Sign-in, save and import requests from a browser to the phones. Short-lived.
CREATE TABLE requests (
  id          TEXT PRIMARY KEY,           -- 32 hex chars
  vault_id    TEXT NOT NULL,
  from_device TEXT NOT NULL,
  kind        TEXT NOT NULL CHECK (kind IN ('fill', 'save', 'import')),
  body        TEXT NOT NULL,
  status      TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected', 'stored')),
  response    TEXT,
  answered_by TEXT,
  expires_at  INTEGER NOT NULL
);

-- Mailbox for pairing a browser or linking a phone before it is a device. Short-lived.
CREATE TABLE pairings (
  id          TEXT PRIMARY KEY,           -- 32 hex chars, only known to whoever sees the QR
  payload     TEXT NOT NULL,
  answer      TEXT,
  expires_at  INTEGER NOT NULL
);

-- Replay protection for signed calls.
CREATE TABLE nonces (
  device_id   TEXT NOT NULL,
  nonce       TEXT NOT NULL,
  at          INTEGER NOT NULL,
  PRIMARY KEY (device_id, nonce)
);

-- Fixed-window rate limits.
CREATE TABLE limits (
  key         TEXT PRIMARY KEY,
  window      INTEGER NOT NULL,
  count       INTEGER NOT NULL
);
