/**
 * TS 5.7+ made Uint8Array generic: Uint8Array<ArrayBufferLike>.
 * WebCrypto/Blob APIs expect BufferSource = ArrayBufferView<ArrayBuffer>.
 * This helper extracts a plain ArrayBuffer from any Uint8Array.
 */
export function buf(u: Uint8Array): ArrayBuffer {
  return u.buffer.slice(u.byteOffset, u.byteOffset + u.byteLength) as ArrayBuffer;
}
