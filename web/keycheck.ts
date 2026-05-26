/**
 * KeyCheck helper for Vault-Budget.
 *
 * Purpose
 * -------
 * The backend stores, alongside the user's Argon2id salt, a small public
 * "keyCheck" string. Its sole purpose is to let the unlock flow fail fast
 * with the right error message ("wrong passphrase") *without* needing to
 * attempt — and fail — a full SQLCipher database decryption.
 *
 * Contract
 * --------
 *     keyCheck = SHA-256(MasterKey)[:16]   (hex-encoded, 32 hex chars)
 *
 * On unlock the client:
 *   1. Derives `MasterKey = Argon2id(passphrase, salt)`.
 *   2. Recomputes `computeKeyCheck(MasterKey)` locally.
 *   3. Compares to the server-stored value.
 *
 * Why this is safe
 * ----------------
 * SHA-256 truncated to 128 bits is a one-way function. Knowing the
 * keyCheck gives an attacker *zero* information that helps recover the
 * MasterKey: they would still need to brute-force Argon2id over the
 * passphrase space, with the keyCheck only acting as a "did I land on
 * the right candidate" oracle once an Argon2id derivation has been run.
 *
 * Crucially, the keyCheck is NOT a substitute for HMAC integrity on the
 * encrypted data: it does not authenticate the ciphertext, only the key.
 * Tampering with sync blobs is caught by HMAC, not by keyCheck.
 *
 * Constant-time comparison is *not required* here — the keyCheck is
 * public by design, so an attacker comparing the two sides learns
 * nothing new from a timing side-channel.
 */

function toHex(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i++) {
    s += bytes[i]!.toString(16).padStart(2, '0');
  }
  return s;
}

/**
 * Compute the keyCheck for a given MasterKey: SHA-256(masterKey)[:16] hex.
 */
export async function computeKeyCheck(masterKey: Uint8Array): Promise<string> {
  // Copy bytes into a fresh ArrayBuffer to defensively avoid leaking a
  // SharedArrayBuffer into WebCrypto, and to detach the buffer from any
  // upstream slice.
  const copy = new Uint8Array(masterKey.byteLength);
  copy.set(masterKey);

  const digest = await crypto.subtle.digest('SHA-256', copy.buffer);
  return toHex(new Uint8Array(digest).slice(0, 16));
}
