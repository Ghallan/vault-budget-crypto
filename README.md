# Vault-Budget — Cryptographic Core (Public)

> **What this repo is** — the *exact* source code of every cryptographic
> primitive used to encrypt your data inside [Vault-Budget](https://vault-budget.com).
> Nothing here is reduced, simplified or marketing-friendly: this is the
> code that runs in your browser and on our backend.
>
> **What this repo is for** — to be **audited**. Vault-Budget claims to be
> zero-knowledge. The claim is verifiable only if anyone can read the code
> that performs the encryption. Here it is, in full, cross-platform.

---

## What is "zero-knowledge" for Vault-Budget?

Three guarantees, technically enforced:

1. **Your passphrase never leaves your device.**
   Argon2id derivation runs locally — the server only receives a salt and a
   16-byte `keyCheck`, never the passphrase nor the derived `MasterKey`.

2. **Your data is encrypted before upload.**
   Banks, accounts, operations, budgets, attachments, B2B invoices: all
   serialised, AES-256-GCM encrypted with a key derived from your
   passphrase, and only *then* sent for storage. The server stores opaque
   `BYTEA` blobs and has no key material to open them.

3. **Sub-keys are domain-separated.**
   HKDF-SHA256 derives independent sub-keys for SQLCipher (local DB), sync
   (vault blobs), HMAC integrity, attachments, signature shares, etc. A
   leak in one domain cannot compromise another.

A small server-side surface remains unencrypted by necessity: account email
(for login), bcrypt password hash, Stripe customer ID, sync metadata
(HLCs, blob sizes, timestamps), short-lived server logs. These are
disclosed in the [public privacy notice](https://vault-budget.com/privacy)
and are minimal by design.

---

## What's in this repo

| Folder         | Contents                                                                 |
|----------------|--------------------------------------------------------------------------|
| `web/`         | Browser-side crypto (WebCrypto + argon2-browser + @scure/bip39)          |
| `backend/`     | Node.js server-side crypto (only used for *generating* shared test vectors — the production backend has **no** decryption capability) |
| `vectors/`     | Synthetic cross-platform test vectors (`crypto-vectors.json`)            |
| `docs/`        | Design documents (Zero-Knowledge model, invariants, threat model)        |

What's **not** here, and why:

* No application code (UI, business logic, persistence) — that's outside
  the audit perimeter for cryptography. The pieces you see here are the
  *only* primitives the production app uses for encryption.
* No production keys, no production data, no infrastructure config.
* No private deployment information.

If you spot something you think is missing for a proper audit, please tell
us (see `SECURITY.md`).

---

## How to audit

1. **Read `docs/ZERO-KNOWLEDGE.md`** for the data-flow and threat model.
2. **Read `docs/INVARIANTS.md`** for the parameter choices, domain
   separation strings, and constant-time-comparison requirements.
3. **Inspect `web/crypto-abstraction-layer.ts` and
   `backend/crypto-abstraction-layer.ts`** side by side. They are
   purposefully kept short and minimal so the diff between platforms is
   trivial to verify.
4. **Run the test vectors** (`vectors/crypto-vectors.json`) against either
   implementation. Both must produce byte-identical outputs.

Same vectors are baked into the iOS and Android implementations of
Vault-Budget; if those are interesting to you, the team can release them
on request.

---

## Cross-platform parity

The single most important invariant: for any given `(passphrase, salt)`,
every platform must derive the same `MasterKey`. Same for every
sub-derivation, every HMAC, every AES-GCM ciphertext under the same key
and nonce. The vectors in `vectors/crypto-vectors.json` are the
contractual test set every platform's implementation is checked against
in CI.

Concretely: if you encrypt a vault on Web and import it on iOS, you must
be able to unlock it with the same passphrase. The cross-platform parity
test is what makes that guarantee technically true rather than just
written on the box.

---

## Licence

MIT — see `LICENSE`. The code here is open so it can be reviewed; you are
free to read, learn from it, port it, fork it.

The Vault-Budget brand and the application itself remain proprietary; this
licence covers only the cryptographic primitive code in this repository.

---

## Security disclosure

Don't open public GitHub issues for security findings.

→ See `SECURITY.md` for the disclosure procedure.
