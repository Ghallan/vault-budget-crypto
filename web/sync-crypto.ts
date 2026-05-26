/**
 * Sync-layer crypto helpers for Vault-Budget.
 *
 * Provides:
 *  - HKDF-SHA256 derivation of a dedicated sync sub-key
 *    (info = "sync-event-key")
 *  - AES-256-GCM encrypt / decrypt for sync payloads (JSON objects)
 *  - AES-256-GCM encrypt / decrypt for raw binary sync blobs
 *  - base64url helpers (browser + Node ≥18)
 *
 * NOTE on the HKDF salt input here: WebCrypto receives `new Uint8Array(32)`
 * (32 zero bytes). Per RFC 5869 §2.2, when no salt is provided HKDF-Extract
 * uses a string of HashLen zeros (32 for SHA-256), which HMAC then pads to
 * the block size with more zeros. The "empty salt" used in
 * crypto-abstraction-layer.ts and the "32 zero bytes" used here are
 * therefore equivalent inputs to HKDF-Extract and produce the same
 * sub-key. The cross-platform test vectors check this equivalence.
 */

const SYNC_EVENT_INFO = 'sync-event-key';

function buf(u8: Uint8Array): ArrayBuffer {
  // Defensive copy: prevents accidentally exposing a SharedArrayBuffer to
  // WebCrypto, and avoids surprising aliasing when the input is a slice.
  return u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength);
}

// ─── Key derivation ────────────────────────────────────────────────────────

/**
 * Derive an AES-256-GCM CryptoKey for sync events from the raw master key.
 * The CryptoKey is non-extractable, so the raw sub-key bytes never leave
 * WebCrypto once derived.
 */
export async function deriveEventKey(masterKeyBytes: Uint8Array): Promise<CryptoKey> {
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    buf(masterKeyBytes),
    'HKDF',
    false,
    ['deriveKey'],
  );

  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new Uint8Array(32),
      info: new TextEncoder().encode(SYNC_EVENT_INFO),
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

// ─── Payload encrypt / decrypt (JSON ↔ base64url) ──────────────────────────

/**
 * Encrypt a JSON-serialisable payload. Output layout:
 *   base64url( IV(12) ‖ ciphertext+tag(16) )
 */
export async function encryptPayload(payload: object, eventKey: CryptoKey): Promise<string> {
  const plaintext = new TextEncoder().encode(JSON.stringify(payload));
  const iv = crypto.getRandomValues(new Uint8Array(12));

  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: buf(iv) },
    eventKey,
    buf(plaintext),
  );

  const combined = new Uint8Array(iv.length + ciphertext.byteLength);
  combined.set(iv, 0);
  combined.set(new Uint8Array(ciphertext), iv.length);

  return base64UrlEncode(combined);
}

/**
 * Inverse of `encryptPayload`.
 */
export async function decryptPayload(encrypted: string, eventKey: CryptoKey): Promise<object> {
  const combined = base64UrlDecode(encrypted);
  const iv = combined.slice(0, 12);
  const ciphertext = combined.slice(12);

  const plaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: buf(iv) },
    eventKey,
    buf(ciphertext),
  );

  return JSON.parse(new TextDecoder().decode(plaintext)) as object;
}

// ─── Blob encrypt / decrypt ────────────────────────────────────────────────

/**
 * Encrypt a binary blob. Output layout: IV(12) ‖ ciphertext+tag(16).
 */
export async function encryptBlob(data: Uint8Array, vaultKey: CryptoKey): Promise<Uint8Array> {
  const iv = crypto.getRandomValues(new Uint8Array(12));

  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: buf(iv) },
    vaultKey,
    buf(data),
  );

  const combined = new Uint8Array(iv.length + ciphertext.byteLength);
  combined.set(iv, 0);
  combined.set(new Uint8Array(ciphertext), iv.length);
  return combined;
}

/**
 * Inverse of `encryptBlob`.
 */
export async function decryptBlob(encrypted: Uint8Array, vaultKey: CryptoKey): Promise<Uint8Array> {
  const iv = encrypted.slice(0, 12);
  const ciphertext = encrypted.slice(12);

  const plaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: buf(iv) },
    vaultKey,
    buf(ciphertext),
  );

  return new Uint8Array(plaintext);
}

// ─── Base64url helpers ─────────────────────────────────────────────────────

function base64UrlEncode(data: Uint8Array): string {
  let base64: string;

  if (typeof btoa === 'function') {
    let binary = '';
    for (const b of data) binary += String.fromCharCode(b);
    base64 = btoa(binary);
  } else {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    base64 = (globalThis as { Buffer?: { from: (d: Uint8Array) => { toString: (e: string) => string } } }).Buffer!.from(data).toString('base64');
  }

  return base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlDecode(str: string): Uint8Array {
  const base64 = str.replace(/-/g, '+').replace(/_/g, '/');
  const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);

  if (typeof atob === 'function') {
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
  }

  return new Uint8Array(
    (globalThis as { Buffer?: { from: (s: string, e: string) => Uint8Array } }).Buffer!.from(padded, 'base64'),
  );
}
