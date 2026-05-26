/**
 * Node.js-compatible crypto implementation for Vitest testing.
 *
 * Uses Node.js crypto module instead of WebCrypto browser APIs.
 * The browser version (crypto-abstraction-layer.ts) uses WebCrypto + argon2-browser.
 * Both produce identical outputs for the same inputs.
 *
 * This file is ONLY used for testing — never imported in browser code.
 */

import { randomBytes, createCipheriv, createDecipheriv, createHmac, hkdf, timingSafeEqual } from 'node:crypto';
import { entropyToMnemonic, mnemonicToEntropy } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';

function hkdfDerive(masterKey: Uint8Array, info: string): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    hkdf('sha256', masterKey, Buffer.alloc(0), info, 32, (err, derivedKey) => {
      if (err) reject(err);
      else resolve(new Uint8Array(derivedKey));
    });
  });
}

export async function deriveSQLCipherKey(masterKey: Uint8Array): Promise<Uint8Array> {
  return hkdfDerive(masterKey, 'sqlcipher');
}

export async function deriveVaultKey(masterKey: Uint8Array): Promise<Uint8Array> {
  return hkdfDerive(masterKey, 'vault-sync');
}

export async function deriveAttachmentKey(masterKey: Uint8Array): Promise<Uint8Array> {
  return hkdfDerive(masterKey, 'attachment');
}

export async function deriveHMACKey(masterKey: Uint8Array): Promise<Uint8Array> {
  return hkdfDerive(masterKey, 'hmac-integrity');
}

export async function encryptBlob(data: Uint8Array, key: Uint8Array): Promise<Uint8Array> {
  const nonce = randomBytes(12);
  return encryptBlobWithNonce(data, key, new Uint8Array(nonce));
}

export async function encryptBlobWithNonce(data: Uint8Array, key: Uint8Array, nonce: Uint8Array): Promise<Uint8Array> {
  const cipher = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
  const encrypted = Buffer.concat([cipher.update(data), cipher.final()]);
  const tag = cipher.getAuthTag();
  const result = new Uint8Array(12 + encrypted.length + 16);
  result.set(nonce, 0);
  result.set(new Uint8Array(encrypted), 12);
  result.set(new Uint8Array(tag), 12 + encrypted.length);
  return result;
}

export async function decryptBlob(blob: Uint8Array, key: Uint8Array): Promise<Uint8Array> {
  if (blob.length < 28) {
    throw new Error(`Encrypted data too short: ${blob.length} bytes, minimum 28`);
  }
  const nonce = blob.slice(0, 12);
  const tag = blob.slice(blob.length - 16);
  const ciphertext = blob.slice(12, blob.length - 16);
  const decipher = createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
  decipher.setAuthTag(tag);
  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return new Uint8Array(decrypted);
}

export async function sign(data: Uint8Array, hmacKey: Uint8Array): Promise<Uint8Array> {
  const hmac = createHmac('sha256', hmacKey);
  hmac.update(data);
  return new Uint8Array(hmac.digest());
}

export async function verify(data: Uint8Array, signature: Uint8Array, hmacKey: Uint8Array): Promise<boolean> {
  const expected = await sign(data, hmacKey);
  if (expected.length !== signature.length) return false;
  return timingSafeEqual(Buffer.from(expected), Buffer.from(signature));
}

export function toMnemonic(masterKey: Uint8Array): string {
  return entropyToMnemonic(masterKey.slice(0, 16), wordlist);
}

export function fromMnemonic(words: string): Uint8Array {
  return mnemonicToEntropy(words, wordlist);
}
