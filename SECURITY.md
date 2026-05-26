# Security Policy — Vault-Budget Crypto Core

## Scope

This repository hosts the **cryptographic primitives** Vault-Budget uses
across Web, iOS, Android and Backend. The scope of disclosures we want to
hear about, *via this repository's process*, is:

* Anything that would let an attacker recover plaintext from data that
  Vault-Budget claims to store encrypted (vault blobs, sync deltas,
  attachments, B2B invoice / signature ciphertexts).
* Anything that would let an attacker forge a signed mutation
  (HMAC integrity bypass) or impersonate another user.
* Any cross-platform divergence in derivation, encryption, or HMAC
  output — i.e. any deviation from the test vectors in `vectors/`.
* Any leak of unencrypted user data through the design itself
  (e.g. a payload that *should* have been encrypted but isn't).

If your finding is about **application bugs that don't affect crypto
guarantees** (an XSS, a missing CSRF token, a UI flaw), please report it
through the regular product channel below rather than this repo — the
crypto repo is intentionally narrow.

## How to report

Email **`contact@vault-budget.com`** with:

* A short description of the issue (one paragraph is fine).
* Affected files / functions and, ideally, a minimal repro or a test
  vector that demonstrates the divergence / leak.
* Whether you would like to be credited publicly when the fix ships
  (and how to name you).

We commit to:

* Acknowledging your email within **3 business days**.
* Giving you a status update within **10 business days** (whether we're
  reproducing, fixing, or disagreeing with the finding).
* Coordinating disclosure with you — we will not publish before you have
  had a chance to review the patch.
* Crediting you in the changelog and on the Vault-Budget site if you wish.

## Out of scope

* Phishing / social engineering against Vault-Budget staff.
* Findings against unsupported, forked or modified versions of this
  code.
* Attacks that require an already-compromised device (an attacker with
  the user's passphrase, root on the device, screen-recording malware,
  etc.) — these are explicitly outside the zero-knowledge threat model.

## A note on the bug-bounty status

This repository is published primarily to make audits possible, not as a
formal paid bug-bounty program. We may decide to reward significant
findings on a case-by-case basis; we will be transparent about that when
we reply.

## Public discussion

Once a fix has shipped and we've agreed disclosure terms with the
reporter, the finding may be summarised in the repo's release notes
and/or on the Vault-Budget security page. Detailed write-ups by the
reporter are welcome.

---

For everything that is **not** a security issue (product feedback,
feature requests, general questions), please use the public contact
page on `https://vault-budget.com` instead — that keeps this inbox
focused.
