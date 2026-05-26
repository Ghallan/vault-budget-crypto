/**
 * Attachment crypto service for Vault-Budget.
 *
 * Provides AES-256-GCM encryption and decryption for file attachments.
 * Uses the Web Crypto API (crypto.subtle) — works in both browser and Node.js 20+.
 * No external dependencies.
 */

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export interface EncryptedAttachment {
  /** Raw ciphertext bytes (without auth tag). */
  ciphertext: ArrayBuffer;
  /** 12-byte nonce encoded as hex string. */
  nonce: string;
  /** 16-byte GCM auth tag encoded as hex string. */
  tag: string;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function bufferToHex(buffer: ArrayBuffer): string {
  return Array.from(new Uint8Array(buffer))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function hexToBuffer(hex: string): ArrayBuffer {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16);
  }
  return bytes.buffer;
}

// ---------------------------------------------------------------------------
// Encrypt
// ---------------------------------------------------------------------------

/**
 * Encrypt a file attachment using AES-256-GCM.
 *
 * @param data    Raw file bytes.
 * @param key     AES-256 CryptoKey (algorithm: AES-GCM, usage: encrypt).
 * @returns       Ciphertext (without tag), nonce, and tag — all separate.
 */
export async function encryptAttachment(
  data: ArrayBuffer,
  key: CryptoKey,
): Promise<EncryptedAttachment> {
  // Generate a random 12-byte nonce (96-bit, recommended for AES-GCM).
  const nonceBytes = new Uint8Array(12);
  crypto.getRandomValues(nonceBytes);

  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: nonceBytes, tagLength: 128 },
    key,
    data,
  );

  // Web Crypto appends the 16-byte auth tag at the end of the ciphertext.
  const encryptedBytes = new Uint8Array(encrypted);
  const ciphertextBytes = encryptedBytes.slice(0, encryptedBytes.length - 16);
  const tagBytes = encryptedBytes.slice(encryptedBytes.length - 16);

  return {
    ciphertext: ciphertextBytes.buffer,
    nonce: bufferToHex(nonceBytes.buffer),
    tag: bufferToHex(tagBytes.buffer),
  };
}

// ---------------------------------------------------------------------------
// Decrypt
// ---------------------------------------------------------------------------

/**
 * Decrypt an encrypted attachment using AES-256-GCM.
 *
 * @param ciphertext  Raw ciphertext bytes (without tag).
 * @param key         AES-256 CryptoKey (algorithm: AES-GCM, usage: decrypt).
 * @param nonce       12-byte nonce as hex string.
 * @param tag         16-byte GCM auth tag as hex string.
 * @returns           Decrypted file bytes.
 * @throws            DOMException if the auth tag is invalid (tampered data).
 */
export async function decryptAttachment(
  ciphertext: ArrayBuffer,
  key: CryptoKey,
  nonce: string,
  tag: string,
): Promise<ArrayBuffer> {
  const nonceBytes = new Uint8Array(hexToBuffer(nonce));
  const tagBytes = new Uint8Array(hexToBuffer(tag));

  // Reassemble ciphertext + tag so Web Crypto can verify integrity.
  const combined = new Uint8Array(ciphertext.byteLength + tagBytes.length);
  combined.set(new Uint8Array(ciphertext), 0);
  combined.set(tagBytes, ciphertext.byteLength);

  return crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: nonceBytes, tagLength: 128 },
    key,
    combined.buffer,
  );
}

// ---------------------------------------------------------------------------
// Key generation helper
// ---------------------------------------------------------------------------

/**
 * Generate a new AES-256-GCM CryptoKey suitable for attachment encryption.
 * Intended for testing and key provisioning.
 */
export async function generateAttachmentKey(): Promise<CryptoKey> {
  return crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt'],
  );
}
