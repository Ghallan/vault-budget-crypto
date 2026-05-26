# Vault-Budget — Cryptographic Core (Public)

> **What this repo is** — the production source of the cryptographic
> primitives that compose [Vault-Budget](https://vault-budget.com)'s
> zero-knowledge boundary. Same files the browser ships, same algorithm
> choices the iOS / Android / Backend implementations are checked
> against. Published as auditable material rather than as a usable
> library.
>
> **What this repo is for** — to be **audited**. Vault-Budget claims
> to be zero-knowledge for vault content. The claim is verifiable only
> if anyone can read the code that performs the encryption. Here it
> is, with cross-platform test vectors and a design document that
> declares its intent so the code can be checked against it.

---

## Two distinct credentials, one product

Vault-Budget uses **two different user credentials**, and the audit
hinges on keeping them separate:

| Credential          | Lives where             | What it grants            | Server-visible?   |
|---------------------|-------------------------|---------------------------|-------------------|
| **Account password** | Server, as `bcrypt(...)` | Logging into the account (billing, device list, sync session). | Yes, in hashed form |
| **Vault passphrase** | Client only, never sent | Deriving the MasterKey that encrypts vault data. | **No, in any form** |

Throughout this repository — code, docs, comments — "passphrase"
refers exclusively to the **vault passphrase**. The account password
is a normal bcrypt-hashed login secret; compromising it lets an
attacker log in and see the same opaque ciphertexts the server
already sees, but **not** decrypt the user's vault. The
zero-knowledge property covers the vault passphrase, not the account
password. `docs/ZERO-KNOWLEDGE.md` opens with this distinction in
detail.

---

## What's in this repo

### `web/` — primitives that compose the ZK boundary

| File                                | Role                                                                          |
|-------------------------------------|-------------------------------------------------------------------------------|
| `crypto-abstraction-layer.ts`       | Argon2id key derivation + the HKDF-SHA256 sub-key fan-out (browser)            |
| `crypto-abstraction-layer-node.ts`  | Same surface, Node.js shim (used to generate the test vectors)                 |
| `buffer-compat.ts`                  | Uint8Array ↔ ArrayBuffer helper                                                |
| `hmac-core.ts`                      | The single HMAC-SHA256 compute / verify pair (constant-time both paths)        |
| `keycheck.ts`                       | `SHA-256(MasterKey)[:16]` fingerprint for fast-fail unlock (see §4 of ZK doc)  |
| `sync-crypto.ts`                    | HKDF sub-key + AES-256-GCM helpers for the sync layer                          |
| `vault-export-crypto.ts`            | AES-256-GCM envelope for portable `.vault-budget` files                        |
| `attachment-crypto.ts`              | AES-256-GCM for receipts / file attachments                                    |
| `signature-share-crypto.ts`         | AES-256-GCM + URL-fragment-key capability links for B2B signature shares       |
| `integrity/integrity-helpers-operation-example.ts` | Worked example of the per-feature canonical form that HMAC integrity covers   |
| `integrity/_types-example.ts`       | Minimal stand-in `Operation` shape so the example compiles standalone          |

### `backend/`

| File                                | Role                                                                          |
|-------------------------------------|-------------------------------------------------------------------------------|
| `crypto-abstraction-layer.ts`       | Node.js mirror, used exclusively for generating the shared test vectors. The production backend has **no decryption capability** for vault content. |

### `vectors/`

`crypto-vectors.json` — synthetic cross-platform test vectors
(`Argon2id`, `HKDF-SHA256` for every allocated `info` string,
`AES-256-GCM` round-trip, `HMAC-SHA256`, `BIP39` round-trip). Every
platform's implementation is checked against these in CI and must
produce byte-identical output.

### `docs/`

* `ZERO-KNOWLEDGE.md` — data flow, server-visible vs server-invisible
  surface, threat model.
* `INVARIANTS.md` — parameter choices, sub-key domain table, things
  you should *not* change without bumping the vector file's `version`.

### `AUDIT-RESPONSE.md`

A line-by-line response to the first external audit (May 2026), with
links to the commits that addressed each finding. Subsequent audits
will get the same treatment.

---

## What's NOT in this repo, and why

* **Application code** (UI, routing, persistence, business logic).
  Out of scope: the audit perimeter is the cryptographic boundary,
  not the full app.
* **The per-feature `<entity>-integrity.ts` canonicalisers** (Account,
  Budget, Goal, Category, Client, Beneficiary, …). They are not
  cryptographic — they all follow the exact same `pipe-joined
  canonical form + computeHmacHex` pattern as the published
  `integrity-helpers-operation-example.ts`. Republishing all of them
  would leak the full product data schema (table names, business
  field names) for no incremental audit benefit. If your audit needs
  to see them, the team will share them under the disclosure
  procedure in `SECURITY.md`.
* **The crypto Web Worker scaffold** (`src/workers/crypto-worker.ts`
  in the Web repo). Argon2id currently runs in the main thread via
  `argon2-browser`; the worker file is a scaffold for moving it
  off-thread without changing any algorithmic choices. Once it
  becomes the actual execution path, it will be added here.
* **Production keys, real user data, infrastructure config.**
  None of these are crypto-relevant and none of them are here.

If you spot something missing for a proper audit, please flag it via
`SECURITY.md`. We'd rather add a file than have you working from
partial material.

---

## How to audit

1. Read `docs/ZERO-KNOWLEDGE.md` for the data-flow and threat model
   (in particular the "two credentials" framing).
2. Read `docs/INVARIANTS.md` for parameter choices and domain
   separation.
3. Inspect `web/crypto-abstraction-layer.ts` and
   `backend/crypto-abstraction-layer.ts` side-by-side. They are kept
   short on purpose so the diff between platforms is trivial to
   verify.
4. Run the test vectors in `vectors/crypto-vectors.json` against
   either implementation. The same vectors run against the iOS and
   Android implementations of Vault-Budget; the team can share those
   on request.

---

## Cross-platform parity

The single most important invariant: for any given `(passphrase,
salt)`, every platform must derive the same `MasterKey`. Same for
every sub-derivation, every HMAC, every AES-GCM ciphertext under the
same key and nonce. `vectors/crypto-vectors.json` is the contractual
test set every platform's implementation is checked against in CI.

Concretely: if you encrypt a vault on Web and import it on iOS, you
must unlock with the same passphrase. Cross-platform parity is what
makes that guarantee technically true rather than merely promised.

---

## Licence

MIT — see `LICENSE`. The code is open so it can be reviewed; you are
free to read, learn from, port, fork it.

The "Vault-Budget" brand and the application itself remain
proprietary; this licence covers only the cryptographic primitive
code in this repository.

---

## Security disclosure

Don't open public GitHub issues for security findings.

→ See `SECURITY.md` for the disclosure procedure.
