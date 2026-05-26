/**
 * Vault-Budget Crypto Abstraction Layer — Web (Browser)
 *
 * Implements 11 cryptographic methods using WebCrypto API + argon2-browser + @scure/bip39.
 * All outputs MUST be identical cross-platform for the same inputs.
 *
 * Argon2id runs in the main thread here; for production, use the Web Worker
 * (crypto-worker.ts) to keep the UI responsive.
 *
 * Security rules:
 * - Passphrase NEVER leaves the device
 * - MasterKey NEVER sent to server
 * - Nonces NEVER reused (CSPRNG)
 * - Constant-time comparison for HMAC verify
 * - No secrets in logs
 */

import { entropyToMnemonic, mnemonicToEntropy } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import argon2 from 'argon2-browser';
import { buf } from './buffer-compat';

// Argon2id parameters — MUST match all platforms
const ARGON2_MEMORY_COST = 65536; // 64 MiB in KiB
const ARGON2_TIME_COST = 3;
const ARGON2_PARALLELISM = 1;
const ARGON2_HASH_LENGTH = 32; // 256 bits

// AES-256-GCM parameters
const AES_NONCE_LENGTH = 12;
const AES_TAG_LENGTH_BITS = 128;

/**
 * Derive the Master Key from a passphrase using Argon2id (WASM).
 */
export async function deriveKey(passphrase: string, salt: Uint8Array): Promise<Uint8Array> {
  const result = await argon2.hash({
    pass: passphrase,
    salt,
    type: argon2.ArgonType.Argon2id,
    mem: ARGON2_MEMORY_COST,
    time: ARGON2_TIME_COST,
    parallelism: ARGON2_PARALLELISM,
    hashLen: ARGON2_HASH_LENGTH,
  });
  return new Uint8Array(result.hash);
}

/**
 * Internal HKDF-SHA256 derivation via WebCrypto.
 */
async function hkdfDerive(masterKey: Uint8Array, info: string): Promise<Uint8Array> {
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    buf(masterKey),
    'HKDF',
    false,
    ['deriveBits']
  );

  const derived = await crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new Uint8Array(0), // empty salt
      info: new TextEncoder().encode(info),
    },
    keyMaterial,
    256 // 32 bytes
  );

  return new Uint8Array(derived);
}

async function _deriveSQLCipherKey(masterKey: Uint8Array): Promise<Uint8Array> {
  return hkdfDerive(masterKey, 'sqlcipher');
}

export async function deriveVaultKey(masterKey: Uint8Array): Promise<Uint8Array> {
  return hkdfDerive(masterKey, 'vault-sync');
}

async function _deriveAttachmentKey(masterKey: Uint8Array): Promise<Uint8Array> {
  return hkdfDerive(masterKey, 'attachment');
}

export async function deriveHMACKey(masterKey: Uint8Array): Promise<Uint8Array> {
  return hkdfDerive(masterKey, 'hmac-integrity');
}

async function _deriveChangeFeedKey(masterKey: Uint8Array): Promise<Uint8Array> {
  return hkdfDerive(masterKey, 'change-feed');
}

/**
 * Encrypt data using AES-256-GCM via WebCrypto.
 * Output format: nonce(12B) || ciphertext || tag(16B)
 *
 * Note: WebCrypto appends the tag to the ciphertext in the output.
 */
export async function encryptBlob(data: Uint8Array, key: Uint8Array): Promise<Uint8Array> {
  const nonce = crypto.getRandomValues(new Uint8Array(AES_NONCE_LENGTH));
  return encryptBlobWithNonce(data, key, nonce);
}

export async function encryptBlobWithNonce(data: Uint8Array, key: Uint8Array, nonce: Uint8Array): Promise<Uint8Array> {
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    buf(key),
    'AES-GCM',
    false,
    ['encrypt']
  );

  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: buf(nonce), tagLength: AES_TAG_LENGTH_BITS },
    cryptoKey,
    buf(data)
  );

  // WebCrypto output = ciphertext || tag
  const encryptedArr = new Uint8Array(encrypted);

  // Our format: nonce || ciphertext || tag
  const result = new Uint8Array(AES_NONCE_LENGTH + encryptedArr.length);
  result.set(nonce, 0);
  result.set(encryptedArr, AES_NONCE_LENGTH);
  return result;
}

/**
 * Decrypt data encrypted with encryptBlob.
 */
export async function decryptBlob(blob: Uint8Array, key: Uint8Array): Promise<Uint8Array> {
  const minLength = AES_NONCE_LENGTH + 16; // nonce + tag minimum
  if (blob.length < minLength) {
    throw new Error(`Encrypted data too short: ${blob.length} bytes, minimum ${minLength}`);
  }

  const nonce = blob.slice(0, AES_NONCE_LENGTH);
  // WebCrypto expects ciphertext || tag
  const ciphertextWithTag = blob.slice(AES_NONCE_LENGTH);

  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    buf(key),
    'AES-GCM',
    false,
    ['decrypt']
  );

  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: buf(nonce), tagLength: AES_TAG_LENGTH_BITS },
    cryptoKey,
    buf(ciphertextWithTag)
  );

  return new Uint8Array(decrypted);
}

/**
 * Compute HMAC-SHA256 signature via WebCrypto.
 */
async function _sign(data: Uint8Array, hmacKey: Uint8Array): Promise<Uint8Array> {
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    buf(hmacKey),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );

  const signature = await crypto.subtle.sign('HMAC', cryptoKey, buf(data));
  return new Uint8Array(signature);
}

/**
 * Verify HMAC-SHA256 signature via WebCrypto (constant-time via WebCrypto internals).
 */
async function _verify(data: Uint8Array, signature: Uint8Array, hmacKey: Uint8Array): Promise<boolean> {
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    buf(hmacKey),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['verify']
  );

  return crypto.subtle.verify('HMAC', cryptoKey, buf(signature), buf(data));
}

/**
 * Convert 128-bit entropy (first 16 bytes of MasterKey) to BIP39 mnemonic.
 */
export function toMnemonic(masterKey: Uint8Array): string {
  const entropy = masterKey.slice(0, 16);
  return entropyToMnemonic(entropy, wordlist);
}

/**
 * Convert BIP39 mnemonic back to 128-bit entropy.
 */
function _fromMnemonic(words: string): Uint8Array {
  return mnemonicToEntropy(words, wordlist);
}

interface _CryptoAbstractionLayer {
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
