/**
 * Vault-Budget Crypto Abstraction Layer — Backend (Node.js)
 *
 * Implements 11 cryptographic methods using native Node.js crypto + argon2 + @scure/bip39.
 * All outputs MUST be identical cross-platform for the same inputs.
 *
 * Security rules:
 * - Passphrase NEVER leaves the device
 * - MasterKey NEVER sent to server
 * - Nonces NEVER reused (CSPRNG)
 * - Constant-time comparison for HMAC verify
 * - No secrets in logs
 */

import {
  randomBytes,
  createCipheriv,
  createDecipheriv,
  createHmac,
  hkdf,
  timingSafeEqual,
} from 'node:crypto';
import argon2 from 'argon2';
import { entropyToMnemonic, mnemonicToEntropy } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';

// Argon2id parameters — MUST match all platforms
const ARGON2_MEMORY_COST = 65536; // 64 MiB in KiB
const ARGON2_TIME_COST = 3;
const ARGON2_PARALLELISM = 1;
const ARGON2_HASH_LENGTH = 32; // 256 bits

// HKDF contexts — MUST match all platforms (UTF-8 encoded)
const HKDF_CONTEXT_SQLCIPHER = 'sqlcipher';
const HKDF_CONTEXT_VAULT_SYNC = 'vault-sync';
const HKDF_CONTEXT_ATTACHMENT = 'attachment';
const HKDF_CONTEXT_HMAC = 'hmac-integrity';

// AES-256-GCM parameters
const AES_NONCE_LENGTH = 12; // 96 bits
const AES_TAG_LENGTH = 16; // 128 bits
const AES_ALGORITHM = 'aes-256-gcm';

/**
 * Promisified HKDF wrapper for Node.js crypto.hkdf
 */
function hkdfDerive(masterKey: Uint8Array, info: string): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    hkdf('sha256', masterKey, Buffer.alloc(0), info, 32, (err, derivedKey) => {
      if (err) {
        reject(err);
      } else {
        resolve(new Uint8Array(derivedKey));
      }
    });
  });
}

/**
 * Derive the Master Key from a passphrase using Argon2id.
 *
 * @param passphrase - User's passphrase (UTF-8)
 * @param salt - 16-byte random salt
 * @returns 32-byte MasterKey
 */
export async function deriveKey(
  passphrase: string,
  salt: Uint8Array,
): Promise<Uint8Array> {
  const hash = await argon2.hash(passphrase, {
    type: argon2.argon2id,
    memoryCost: ARGON2_MEMORY_COST,
    timeCost: ARGON2_TIME_COST,
    parallelism: ARGON2_PARALLELISM,
    hashLength: ARGON2_HASH_LENGTH,
    salt: Buffer.from(salt),
    raw: true,
  });
  return new Uint8Array(hash);
}

/**
 * Derive SQLCipher database encryption key via HKDF-SHA256.
 */
export async function deriveSQLCipherKey(masterKey: Uint8Array): Promise<Uint8Array> {
  return hkdfDerive(masterKey, HKDF_CONTEXT_SQLCIPHER);
}

/**
 * Derive sync vault encryption key via HKDF-SHA256.
 */
export async function deriveVaultKey(masterKey: Uint8Array): Promise<Uint8Array> {
  return hkdfDerive(masterKey, HKDF_CONTEXT_VAULT_SYNC);
}

/**
 * Derive attachment encryption key via HKDF-SHA256.
 */
export async function deriveAttachmentKey(masterKey: Uint8Array): Promise<Uint8Array> {
  return hkdfDerive(masterKey, HKDF_CONTEXT_ATTACHMENT);
}

/**
 * Derive HMAC integrity signing key via HKDF-SHA256.
 */
export async function deriveHMACKey(masterKey: Uint8Array): Promise<Uint8Array> {
  return hkdfDerive(masterKey, HKDF_CONTEXT_HMAC);
}

/**
 * Encrypt data using AES-256-GCM.
 *
 * Output format: nonce(12B) || ciphertext || tag(16B)
 *
 * @param data - Plaintext to encrypt
 * @param key - 32-byte encryption key
 * @returns Concatenated nonce + ciphertext + tag
 */
export async function encryptBlob(
  data: Uint8Array,
  key: Uint8Array,
): Promise<Uint8Array> {
  const nonce = randomBytes(AES_NONCE_LENGTH);
  return encryptBlobWithNonce(data, key, new Uint8Array(nonce));
}

/**
 * Encrypt with a specific nonce (for testing only — production uses random nonce).
 */
export async function encryptBlobWithNonce(
  data: Uint8Array,
  key: Uint8Array,
  nonce: Uint8Array,
): Promise<Uint8Array> {
  const cipher = createCipheriv(AES_ALGORITHM, key, nonce, {
    authTagLength: AES_TAG_LENGTH,
  });
  const encrypted = Buffer.concat([cipher.update(data), cipher.final()]);
  const tag = cipher.getAuthTag();

  // nonce || ciphertext || tag
  const result = new Uint8Array(AES_NONCE_LENGTH + encrypted.length + AES_TAG_LENGTH);
  result.set(nonce, 0);
  result.set(new Uint8Array(encrypted), AES_NONCE_LENGTH);
  result.set(new Uint8Array(tag), AES_NONCE_LENGTH + encrypted.length);
  return result;
}

/**
 * Decrypt data encrypted with encryptBlob.
 *
 * @param blob - nonce(12B) || ciphertext || tag(16B)
 * @param key - 32-byte encryption key
 * @returns Decrypted plaintext
 * @throws If authentication fails or data is too short
 */
export async function decryptBlob(
  blob: Uint8Array,
  key: Uint8Array,
): Promise<Uint8Array> {
  const minLength = AES_NONCE_LENGTH + AES_TAG_LENGTH;
  if (blob.length < minLength) {
    throw new Error(
      `Encrypted data too short: ${blob.length} bytes, minimum ${minLength}`,
    );
  }

  const nonce = blob.slice(0, AES_NONCE_LENGTH);
  const tag = blob.slice(blob.length - AES_TAG_LENGTH);
  const ciphertext = blob.slice(AES_NONCE_LENGTH, blob.length - AES_TAG_LENGTH);

  const decipher = createDecipheriv(AES_ALGORITHM, key, nonce, {
    authTagLength: AES_TAG_LENGTH,
  });
  decipher.setAuthTag(tag);
  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return new Uint8Array(decrypted);
}

/**
 * Compute HMAC-SHA256 signature.
 *
 * @param data - Data to sign
 * @param hmacKey - 32-byte HMAC key
 * @returns 32-byte HMAC signature
 */
export async function sign(data: Uint8Array, hmacKey: Uint8Array): Promise<Uint8Array> {
  const hmac = createHmac('sha256', hmacKey);
  hmac.update(data);
  return new Uint8Array(hmac.digest());
}

/**
 * Verify an HMAC-SHA256 signature using constant-time comparison.
 *
 * @param data - Original data
 * @param signature - 32-byte HMAC to verify
 * @param hmacKey - 32-byte HMAC key
 * @returns true if valid, false if tampered
 */
export async function verify(
  data: Uint8Array,
  signature: Uint8Array,
  hmacKey: Uint8Array,
): Promise<boolean> {
  const expected = await sign(data, hmacKey);
  if (expected.length !== signature.length) {
    return false;
  }
  return timingSafeEqual(Buffer.from(expected), Buffer.from(signature));
}

/**
 * Convert 128-bit entropy (first 16 bytes of MasterKey) to BIP39 mnemonic.
 *
 * @param masterKey - 32-byte MasterKey (first 16 bytes used as entropy)
 * @returns 12 space-separated English words
 */
export function toMnemonic(masterKey: Uint8Array): string {
  const entropy = masterKey.slice(0, 16); // 128 bits
  return entropyToMnemonic(entropy, wordlist);
}

/**
 * Convert BIP39 mnemonic back to 128-bit entropy.
 *
 * @param words - 12 space-separated English words
 * @returns 16 bytes (128 bits) of entropy
 * @throws If mnemonic is invalid
 */
export function fromMnemonic(words: string): Uint8Array {
  return mnemonicToEntropy(words, wordlist);
}

/**
 * Full CryptoAbstractionLayer interface for type checking.
 */
export interface CryptoAbstractionLayer {
  deriveKey(passphrase: string, salt: Uint8Array): Promise<Uint8Array>;
  deriveSQLCipherKey(masterKey: Uint8Array): Promise<Uint8Array>;
  deriveVaultKey(masterKey: Uint8Array): Promise<Uint8Array>;
  deriveAttachmentKey(masterKey: Uint8Array): Promise<Uint8Array>;
  deriveHMACKey(masterKey: Uint8Array): Promise<Uint8Array>;
  encryptBlob(data: Uint8Array, key: Uint8Array): Promise<Uint8Array>;
  decryptBlob(blob: Uint8Array, key: Uint8Array): Promise<Uint8Array>;
  sign(data: Uint8Array, hmacKey: Uint8Array): Promise<Uint8Array>;
  verify(data: Uint8Array, signature: Uint8Array, hmacKey: Uint8Array): Promise<boolean>;
  toMnemonic(masterKey: Uint8Array): string;
  fromMnemonic(words: string): Uint8Array;
}
