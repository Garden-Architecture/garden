// Bounded exchange binding for a Ledger-qualified external Node identity.
// The Product Tree Standard permits stable references; this codec is a
// reference-implementation convention, not an amendment to that standard.
export interface QualifiedReference { tenant: string; ledger: string; id: string }
const prefix = 'garden-ref:v1:';
export function formatQualifiedReference(reference: QualifiedReference): string {
  if (![reference.tenant, reference.ledger, reference.id].every((s) => typeof s === 'string' && s.trim().length > 0)) throw new Error('Invalid qualified reference');
  return prefix + Buffer.from(JSON.stringify([reference.tenant, reference.ledger, reference.id]), 'utf8').toString('base64url');
}
export function parseQualifiedReference(value: string): QualifiedReference {
  if (!value.startsWith(prefix)) throw new Error('Unqualified external reference requires an explicit authority mapping');
  const encoded = value.slice(prefix.length);
  if (!/^[A-Za-z0-9_-]+$/.test(encoded)) throw new Error('Invalid qualified reference');
  let parts: unknown;
  try { parts = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')); } catch { throw new Error('Invalid qualified reference'); }
  if (!Array.isArray(parts) || parts.length !== 3 || !parts.every((x) => typeof x === 'string' && x.trim().length > 0)) throw new Error('Invalid qualified reference');
  const reference = { tenant: parts[0] as string, ledger: parts[1] as string, id: parts[2] as string };
  if (formatQualifiedReference(reference) !== value) throw new Error('Noncanonical qualified reference');
  return reference;
}
