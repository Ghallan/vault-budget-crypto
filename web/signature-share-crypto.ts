/**
 * Signature-share crypto helpers for Vault-Budget.
 *
 * Vault-Budget B2B can let a user mail / SMS / IM a *capability URL* of
 * the form:
 *
 *     https://app.vault-budget.com/sign/<token>#k=<base64url-key>
 *
 * Here `<token>` is an opaque server-side identifier (no PII, no payload),
 * and `<key>` is a fresh AES-256 key encoded in the URL **fragment**. The
 * fragment is never sent to the server, so even Vault-Budget cannot
 * decrypt the share envelope — only the recipient with the link can.
 *
 * This file contains the cryptographic helpers used at both ends:
 *
 *   - generateShareKey      — fresh 256-bit AES key
 *   - encryptBytesWithKey   — AES-256-GCM, IV(12) ‖ ciphertext ‖ tag, base64
 *   - decryptBytesWithKey   — inverse
 *   - buildShareUrl         — assembles the capability URL
 *   - parseShareLocation    — extracts token + key from a URL on load
 *
 * The application-level envelope (PDF bytes, invoice header, sender
 * signature image, consent text, …) is serialised to JSON and encrypted
 * with these helpers before upload. The server stores an opaque
 * `BYTEA` ciphertext blob and the public token only.
 *
 * As of May 2026 the server additionally **no longer persists** the
 * consent text, the recipient e-mail hint, the viewer IP or the viewer
 * user-agent: anything plaintext that used to live next to the
 * ciphertext was either moved inside the envelope (consent text) or
 * dropped (recipient hint and viewer metadata).
 */

// ─── Encoding helpers ──────────────────────────────────────────────────────

function base64Encode(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...Array.from(bytes.subarray(i, i + 0x8000)));
  }
  return btoa(binary);
}

function base64Decode(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function base64urlFromBytes(bytes: Uint8Array): string {
  return base64Encode(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function bytesFromBase64url(s: string): Uint8Array {
  const padded = s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4);
  return base64Decode(padded);
}

function u8Concat(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((s, p) => s + p.length, 0);
  const out = new Uint8Array(total);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

// ─── Crypto core ───────────────────────────────────────────────────────────

async function importKey(raw: Uint8Array, usages: KeyUsage[]): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'raw',
    raw.buffer as ArrayBuffer,
    { name: 'AES-GCM', length: 256 },
    false,
    usages,
  );
}

/** Random 256-bit AES key. */
export function generateShareKey(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(32));
}

/**
 * AES-256-GCM encrypt with a fresh 12-byte IV.
 * Output layout (base64-encoded): IV(12) ‖ ciphertext ‖ tag(16).
 */
export async function encryptBytesWithKey(
  keyRaw: Uint8Array,
  plaintext: Uint8Array,
): Promise<string> {
  const key = await importKey(keyRaw, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, tagLength: 128 },
      key,
      plaintext as BufferSource,
    ),
  );
  return base64Encode(u8Concat([iv, ct]));
}

/**
 * Inverse of `encryptBytesWithKey`. Expects the same layout
 * IV(12) ‖ ciphertext ‖ tag(16) base64-encoded.
 *
 * NB: we copy the IV and ciphertext into their own buffers before
 * passing them to WebCrypto. `raw.subarray(...).buffer` returns the
 * *entire* underlying ArrayBuffer, not a slice, which silently corrupts
 * the IV length and makes GCM reject the tag.
 */
export async function decryptBytesWithKey(
  keyRaw: Uint8Array,
  b64: string,
): Promise<Uint8Array> {
  const raw = base64Decode(b64);
  if (raw.length < 13) throw new Error('signature-share: ciphertext too short');
  const iv = new Uint8Array(raw.subarray(0, 12));
  const ct = new Uint8Array(raw.subarray(12));
  const key = await importKey(keyRaw, ['decrypt']);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, tagLength: 128 }, key, ct);
  return new Uint8Array(pt);
}

// ─── Capability URL helpers ────────────────────────────────────────────────

/**
 * Build the capability URL the sender copies / e-mails / SMSes to the
 * recipient. The key lives in the fragment and never reaches the server.
 */
export function buildShareUrl(baseUrl: string, token: string, keyRaw: Uint8Array): string {
  const keyPart = base64urlFromBytes(keyRaw);
  return `${baseUrl}/sign/${encodeURIComponent(token)}#k=${keyPart}`;
}

/**
 * Inverse of `buildShareUrl`. Reads the token + AES key from the current
 * window location at the receiving end. Returns `null` when the URL is
 * incomplete (e.g. fragment stripped by a chat client).
 */
export function parseShareLocation(
  pathname: string,
  hash: string,
): { token: string; keyRaw: Uint8Array } | null {
  const match = pathname.match(/\/sign\/([^/?#]+)/);
  if (!match) return null;
  const token = decodeURIComponent(match[1]!);
  const hashClean = hash.replace(/^#/, '');
  const params = new URLSearchParams(hashClean);
  const k = params.get('k');
  if (!k) return null;
  try {
    return { token, keyRaw: bytesFromBase64url(k) };
  } catch {
    return null;
  }
}
