/**
 * Stand-in for the production `Operation` type, kept here so the example
 * canonicaliser type-checks against a minimal, public shape.
 *
 * The real type has more fields; only the fields that participate in the
 * canonical form (and therefore in the HMAC) are listed here.
 */
export interface Operation {
  id: string;
  compteId: string;
  montantCentimes: number;
  libelle: string;
  dateOperation: string;
  type: string;
  statut: string;
  beneficiaireId: string | null;
  quantity: string | null;
  hashIntegrite: string;
}
