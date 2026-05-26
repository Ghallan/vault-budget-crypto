/**
 * Vault Export Crypto — AES-256-GCM encryption for .vault-budget files.
 *
 * Uses HKDF to derive a dedicated export sub-key from the masterKey,
 * then AES-256-GCM to encrypt the SQLite data blob.
 *
 * Binary format of encrypted blob:
 *   [12 bytes] Nonce (IV)
 *   [N bytes]  Ciphertext + GCM auth tag (16 bytes)
 *
 * Works in both browser (WebCrypto) and Node.js 18+ (globalThis.crypto.subtle).
 */

import { buf } from './buffer-compat';

const AES_NONCE_LENGTH = 12;
const HKDF_INFO = 'vault-export';

/**
 * Derive a dedicated AES-256-GCM key for vault export encryption.
 */
async function deriveExportKey(
  masterKey: Uint8Array,
  usage: KeyUsage,
): Promise<CryptoKey> {
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    buf(masterKey),
    'HKDF',
    false,
    ['deriveKey'],
  );

  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new Uint8Array(0),
      info: new TextEncoder().encode(HKDF_INFO),
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    [usage],
  );
}

/**
 * Encrypt a data blob for vault export.
 *
 * @param dataBlob - Raw SQLite database binary.
 * @param masterKey - The user's 32-byte master key.
 * @returns Encrypted blob: nonce(12) || ciphertext || GCM-tag(16).
 */
export async function encryptExportBlob(
  dataBlob: ArrayBuffer,
  masterKey: Uint8Array,
): Promise<ArrayBuffer> {
  const exportKey = await deriveExportKey(masterKey, 'encrypt');
  const nonce = crypto.getRandomValues(new Uint8Array(AES_NONCE_LENGTH));

  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: buf(nonce), tagLength: 128 },
    exportKey,
    dataBlob,
  );

  // Prepend nonce to ciphertext+tag
  const result = new Uint8Array(AES_NONCE_LENGTH + encrypted.byteLength);
  result.set(nonce, 0);
  result.set(new Uint8Array(encrypted), AES_NONCE_LENGTH);
  return result.buffer as ArrayBuffer;
}

/**
 * Decrypt a vault export blob.
 *
 * @param encryptedBlob - nonce(12) || ciphertext || GCM-tag(16).
 * @param masterKey - The user's 32-byte master key.
 * @returns Decrypted SQLite database binary.
 * @throws If decryption fails (wrong key or tampered data).
 */
export async function decryptExportBlob(
  encryptedBlob: ArrayBuffer,
  masterKey: Uint8Array,
): Promise<ArrayBuffer> {
  const minSize = AES_NONCE_LENGTH + 16; // nonce + tag minimum
  if (encryptedBlob.byteLength < minSize) {
    throw new Error('Encrypted blob too short');
  }

  const exportKey = await deriveExportKey(masterKey, 'decrypt');
  const data = new Uint8Array(encryptedBlob);
  const nonce = data.slice(0, AES_NONCE_LENGTH);
  const ciphertextWithTag = data.slice(AES_NONCE_LENGTH);

  return crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: buf(nonce), tagLength: 128 },
    exportKey,
    buf(ciphertextWithTag),
  );
}
