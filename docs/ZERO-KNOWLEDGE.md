# Zero-Knowledge Design — Vault-Budget

This document is the *design intent* you should cross-check against the
code in `web/` and `backend/`. If the code disagrees with what you read
here, **the code is wrong** — please tell us (see `SECURITY.md`).

---

## 1. What the server can see, what it can't

### Server CAN see

* Account identity: email, bcrypt password hash, locale preference.
* Subscription metadata: Stripe customer id, plan, invoice metadata
  (delegated to Stripe).
* Argon2id salt (16 bytes) + a 16-byte `keyCheck` (used to fail fast when
  the user mistypes the passphrase, without revealing the key).
* Vault blobs as opaque `BYTEA`: sizes, timestamps, sync metadata
  (Hybrid-Logical-Clock vector, blob version). **No plaintext.**
* Per-row sync deltas, also opaque `BYTEA`.
* Server-side technical logs (IP, user-agent, request paths) kept for
  ≤ 30 days, used for abuse detection and incident forensics, never
  cross-referenced with vault content.
* Feature requests and contact-form messages — these are intentionally
  plaintext because the team has to read them to act on them.
* Signature shares (B2B): the AES-GCM ciphertext, an opaque public token,
  the expiry timestamp, and (optionally) the SHA-256 hash of an OTP. As
  of May 2026: no plaintext metadata is persisted (`consent_text`,
  `signer_email_hint`, `viewer_ip`, `viewer_user_agent` were removed).

### Server CANNOT see

* The passphrase. It is processed only in the client, by Argon2id, and
  the derivation runs in a Web Worker on Web for UX reasons.
* The `MasterKey` (32 bytes). Argon2id output stays client-side; only
  derived sub-keys are used, and even those don't leave the device.
* Any vault content: transactions, amounts, labels, categories, budgets,
  goals, simulations, attachments, B2B invoices, B2B clients.
* The contents of a signature share (PDF + envelope).
* The OTP itself, even when used to gate a share (only the SHA-256 hash
  is uploaded).

---

## 2. Key derivation chain

```
passphrase ── Argon2id(memory=64 MiB, t=3, p=1, hashLen=32) ──► MasterKey
                              ▲
                              │ salt (16 bytes random, stored server-side)
                              │
MasterKey ── HKDF-SHA256(info="sqlcipher",    length=32) ──► SQLCipherKey
          ── HKDF-SHA256(info="vault-sync",   length=32) ──► VaultSyncKey
          ── HKDF-SHA256(info="hmac-integrity", length=32) ──► HMACKey
          ── HKDF-SHA256(info="attachment",   length=32) ──► AttachmentKey
          ── HKDF-SHA256(info="<other domain>", length=32) ──► ...
```

The `info` strings define **disjoint cryptographic domains**: a key
recovered from one domain cannot be substituted into another. If you add
a new sub-key for a new feature, add a new `info` string — never reuse
one.

The salt for HKDF is the empty string by convention (HKDF-Extract with an
empty salt is well-defined and the salt's role is already played by the
unique Argon2id-derived MasterKey).

---

## 3. AES-256-GCM envelope

Every encrypted blob in Vault-Budget follows the same layout:

```
| 12 bytes IV (nonce, random per encryption) | ciphertext | 16 bytes tag |
```

* IV: `crypto.getRandomValues(new Uint8Array(12))` (Web) /
  `randomBytes(12)` (Node). **Never reused** with the same key.
* AAD (additional authenticated data): not used by the framework today.
  HMAC integrity is enforced on a higher layer (see §4).
* Tag length: 128 bits (the standard, and the only value WebCrypto
  exposes).

The "blob too short" error you'll see in code is a length check
guarding against truncation before WebCrypto would otherwise throw an
opaque `OperationError`.

---

## 4. HMAC integrity

For mutation events that travel through the sync protocol, the framework
adds an HMAC-SHA256 signature using the dedicated `hmac-integrity`
sub-key:

```
sig = HMAC-SHA256(HMACKey, canonical_bytes(payload))
```

* `canonical_bytes` is deterministic JSON serialisation (sorted keys,
  no whitespace, UTF-8). Per-feature canonicalisers live alongside the
  feature; the *core* HMAC compute/verify is the single function
  `web/hmac-core.ts` so there is exactly one constant-time-compare
  implementation in the project.
* Verify uses `timingSafeEqual` in Node and a constant-time pure-JS
  XOR-fold fallback in the browser path. **Both paths must be constant
  time** — that's the most common failure mode in DIY HMAC, please flag
  if you find a leak.

---

## 5. BIP39 recovery kit

The first **128 bits** of the `MasterKey` are encoded as a 12-word
BIP39 English mnemonic, used for the user-facing "recovery kit". This
mnemonic alone can re-derive a MasterKey *byte-for-byte* identical to
the one Argon2id produced, **provided the same salt is available on the
server**.

In other words: the mnemonic is not a passphrase replacement, it's a
passphrase recovery aid for users who have it written down. The server
still requires the salt and the keyCheck to confirm the unlock.

---

## 6. Threat model — what we defend against

* **Curious server operator / database breach**: can read account email,
  bcrypt hash, salt, opaque blobs, sync metadata. Cannot decrypt vault
  content without the user's passphrase.
* **Network adversary on a TLS path**: TLS terminates at the Caddy edge.
  Application-layer ciphertext continues past TLS: even if TLS were
  broken, vault content remains opaque.
* **Compromised peer device**: if a user has multiple devices and one is
  fully compromised, the attacker holds the MasterKey and can read all
  vault content on that device. Device revocation does NOT
  retroactively re-encrypt past blobs; that's an explicit limitation,
  consistent with all multi-device E2EE systems.

## 7. Threat model — what we DO NOT defend against

* A user picking a weak / guessable passphrase. Argon2id raises the
  cost of brute force but cannot rescue a 4-character passphrase.
  Vault-Budget enforces a minimum entropy target client-side
  (passphrase strength meter) but cannot reach into the user's head.
* Malware on the user's device that can keylog or screen-record while
  the vault is unlocked. Vault-Budget is a userland application; it
  cannot enforce hardware-level isolation.
* Coercion of the user. Out of scope.
* Side-channel attacks on Argon2id from a malicious co-tenant on the
  user's hardware (e.g. timing in a shared browser process). Also out
  of scope.

## 8. Things you might expect to find here that you won't

* No HKDF salt that varies per-user. We use the empty-salt HKDF
  variant because the per-user randomness already comes from the
  Argon2id-derived MasterKey. This is RFC 5869's documented usage.
* No password-equivalent token sent to the server during login. The
  server stores bcrypt(password) for legacy account recovery flows and
  the Argon2id salt + 16-byte `keyCheck` for vault unlock validation;
  the two paths don't share material.
* No "escrow" key, no "company unlock" key. The server has no
  capability to decrypt your vault, even with a court order. This is
  the *technical* meaning of zero-knowledge for this product.

---

If anything above reads differently from what the code does, that's
either a documentation drift (please tell us) or a bug we want to fix
(please tell us). Either way: `contact@vault-budget.com`.
