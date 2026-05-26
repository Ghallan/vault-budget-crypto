/**
 * HMAC integrity helpers for operations.
 *
 * The canonical format is:
 *   id|compte_id|montant_centimes|libelle|date_operation|type|statut|beneficiaire_id
 *
 * All fields are stringified and joined with pipe characters.
 * The HMAC is computed with HMAC-SHA256 using the derived HMAC key.
 */

import type { Operation } from './_types-example';
import { computeHmacHex, verifyHmacHex } from '../hmac-core';

/**
 * Builds the canonical byte representation of an operation for HMAC.
 *
 * The statut field is included because pointing/reconciliation changes
 * must trigger HMAC recalculation (Story 2.3).
 */
export function canonicalizeOperation(op: Operation): Uint8Array {
  const parts = [
    op.id,
    op.compteId,
    String(op.montantCentimes),
    op.libelle,
    op.dateOperation,
    op.type,
    op.statut,
    op.beneficiaireId ?? '',
  ];

  // Append quantity only if non-null — backward-compat: existing ops (quantity null)
  // produce the same hash as before the migration
  if (op.quantity !== null && op.quantity !== undefined) {
    parts.push(op.quantity);
  }

  const canonical = parts.join('|');
  return new TextEncoder().encode(canonical);
}

/**
 * Computes HMAC-SHA256 of the canonical operation and returns it as a
 * lowercase hex string.
 */
export function computeHashIntegrite(
  op: Operation,
  hmacKey: Uint8Array,
): Promise<string> {
  return computeHmacHex(canonicalizeOperation(op), hmacKey);
}

/**
 * Verifies that an operation's hash_integrite matches a freshly computed HMAC.
 */
export function verifyHashIntegrite(
  op: Operation,
  hmacKey: Uint8Array,
): Promise<boolean> {
  return verifyHmacHex(canonicalizeOperation(op), hmacKey, op.hashIntegrite);
}
