import { z } from 'zod';
import type { LedgerResult } from '../../core/ledgers/contract.js';

const entry = z.object({ kind: z.enum(['node', 'link', 'material']), id: z.string().min(1).max(512), seenInHistory: z.boolean() }).strict();
const response = z.object({ authority: z.object({ tenant: z.string().min(1), ledger: z.literal('product') }).strict(), position: z.number().int().nonnegative().safe(), entries: z.array(entry) }).strict();
type AuditAdapter = { auditIdentities(input: unknown): Promise<LedgerResult<unknown>> };

// A comparison is meaningful only when every chunk was read from the same
// Ledger history position. It is not a reservation and cannot authorize import.
export async function auditInitialIntents(adapter: AuditAdapter, input: unknown, tenant: string) {
  const intents = z.array(z.object({ kind: z.enum(['CreateNode', 'CreateLink', 'CreateMaterial']), payload: z.record(z.string(), z.unknown()) }).passthrough()).min(1).parse(input);
  const ids = new Set<string>();
  const candidates = intents.map((intent) => {
    const spec = { CreateNode: ['node', 'node_id'], CreateLink: ['link', 'link_id'], CreateMaterial: ['material', 'material_id'] } as const;
    const [kind, field] = spec[intent.kind];
    const id = z.string().min(1).max(512).parse(intent.payload[field]);
    const identity = JSON.stringify([kind, id]);
    if (ids.has(identity)) throw new Error('Duplicate proposed identity');
    ids.add(identity);
    return { kind, id };
  });
  let position: number | undefined;
  const entries: z.infer<typeof entry>[] = [];
  for (let i = 0; i < candidates.length; i += 512) {
    const batch = candidates.slice(i, i + 512);
    const result = await adapter.auditIdentities({ candidates: batch });
    if (!result.ok) throw new Error('Identity audit unavailable or denied');
    const checked = response.parse(result.value);
    if (checked.authority.tenant !== tenant || (position !== undefined && checked.position !== position) || checked.entries.length !== batch.length) throw new Error('Identity audit authority or position changed');
    for (let j = 0; j < batch.length; j++) if (checked.entries[j]!.id !== batch[j]!.id || checked.entries[j]!.kind !== batch[j]!.kind) throw new Error('Identity audit response mismatch');
    position = checked.position;
    entries.push(...checked.entries);
  }
  return { authority: { tenant, ledger: 'product' }, position, entries, limitation: 'History snapshot only; not a reservation or authorization to import.' };
}

// Planning records a provisional plan but performs no effect or approval.
// If the Ledger moves while planning, the persisted plan is not returned as a
// successful preflight and remains an unapproved historical planning fact.
export async function prepareInitialLoad(adapter: AuditAdapter & { plan(input: unknown, context: import('../../core/ledgers/contract.js').LedgerOperationContext): Promise<LedgerResult<unknown>> }, input: unknown, context: import('../../core/ledgers/contract.js').LedgerOperationContext) {
  const audit = await auditInitialIntents(adapter, input, context.tenantId);
  if (audit.entries.some((item) => item.seenInHistory)) throw new Error('Proposed identities already occur in Ledger history');
  const result = await adapter.plan({ intents: input }, context);
  if (!result.ok) throw new Error('Initial-load planning unavailable or denied');
  const plan = z.object({ id: z.string().min(1), hash: z.string().min(1), asof_seq: z.number().int().nonnegative().safe(), intents: z.array(z.unknown()) }).passthrough().parse(result.value);
  if (plan.asof_seq !== audit.position) throw new Error('Ledger moved after audit; unapproved plan retained');
  const canonical = (value: unknown): unknown => Array.isArray(value) ? value.map(canonical) : typeof value === 'object' && value !== null ? Object.fromEntries(Object.entries(value).sort(([a], [b]) => a.localeCompare(b)).map(([key, item]) => [key, canonical(item)])) : value;
  if (JSON.stringify(canonical(plan.intents)) !== JSON.stringify(canonical(input))) throw new Error('Returned plan does not match requested intents; unapproved plan retained');
  return { audit, plan, limitation: 'Provisional plan only; no approval or effect.' };
}
