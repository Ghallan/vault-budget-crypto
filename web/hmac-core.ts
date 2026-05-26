/**
 * HMAC-SHA256 core helpers — single implementation for every *-integrity.ts.
 *
 * Before this existed, 16 integrity files each hand-rolled the same Node/WebCrypto
 * branch + constant-time compare. Those now only need to define their own
 * `canonicalize*()` and delegate here.
 *
 * All functions prefer WebCrypto (available in Node ≥20 and all browsers); the
 * `node:crypto` fallback is kept for environments that flag WebCrypto off.
 */

import { buf } from './buffer-compat';

/**
 * Compute HMAC-SHA256 of `data` using `key`. Returns a lowercase hex string.
 */
export async function computeHmacHex(
  data: Uint8Array,
  key: Uint8Array,
): Promise<string> {
  if (typeof globalThis.process !== 'undefined') {
    const { createHmac } = await import('node:crypto');
    const hmac = createHmac('sha256', key);
    hmac.update(data);
    return hmac.digest('hex');
  }

  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    buf(key),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', cryptoKey, buf(data));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Verify the HMAC of `data` with `key` equals `expectedHex` (constant-time).
 *
 * Returns false on any length mismatch or decode failure.
 */
export async function verifyHmacHex(
  data: Uint8Array,
  key: Uint8Array,
  expectedHex: string,
): Promise<boolean> {
  const actual = await computeHmacHex(data, key);

  if (typeof globalThis.process !== 'undefined') {
    try {
      const { timingSafeEqual } = await import('node:crypto');
      const a = Buffer.from(actual, 'hex');
      const b = Buffer.from(expectedHex, 'hex');
      if (a.length !== b.length) return false;
      return timingSafeEqual(a, b);
    } catch {
      // fall through to pure-JS compare
    }
  }

  if (actual.length !== expectedHex.length) return false;
  let diff = 0;
  for (let i = 0; i < actual.length; i++) {
    diff |= actual.charCodeAt(i) ^ expectedHex.charCodeAt(i);
  }
  return diff === 0;
}
