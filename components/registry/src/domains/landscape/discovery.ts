import { z } from 'zod';
import type { DomainLedgerRegistry } from '../../core/ledgers/registry.js';
import type { LedgerOperationContext } from '../../core/ledgers/contract.js';
import { landscapeMappingSchema, reviewMappingCandidates, type LandscapeMapping, type MappingCandidate } from './mapping.js';

const inventorySchema = z.object({
  source: z.string().min(1),
  records: z.array(z.object({ id: z.string().min(1), fields: z.record(z.string(), z.unknown()) }).strict()).max(1000),
}).strict();

export interface InventoryReview {
  mapping: LandscapeMapping;
  records: Array<{ sourceId: string; fields: Record<string, unknown> }>;
  candidates: ReturnType<typeof reviewMappingCandidates>;
}

// The caller must supply a currently authorised read-only connection. Its
// transport provides authentication and enforces the external data boundary.
export async function discoverInventory(
  mappingInput: unknown,
  candidates: MappingCandidate[],
  read: () => Promise<unknown>,
): Promise<InventoryReview> {
  const mapping = landscapeMappingSchema.parse(mappingInput);
  if (mapping.source.identifierField !== 'id') throw new Error('Unsupported source identifier field');
  const inventory = inventorySchema.parse(await read());
  if (inventory.source !== mapping.source.system) throw new Error('Inventory source identity mismatch');
  const seen = new Set<string>();
  const records = inventory.records.map((record) => {
    if (seen.has(record.id)) throw new Error('Duplicate inventory identity');
    seen.add(record.id);
    const fields: Record<string, unknown> = {};
    for (const field of mapping.fields) {
      if (!(field.source in record.fields)) throw new Error('Mapped source field unavailable');
      fields[field.target] = record.fields[field.source];
    }
    return { sourceId: record.id, fields };
  });
  if (candidates.some((candidate) => !seen.has(candidate.sourceId))) throw new Error('Candidate source unavailable');
  return { mapping, records, candidates: reviewMappingCandidates(candidates) };
}

// A plan remains provisional until the owning Ledger's Gate accepts its
// exact approval at apply time. Fresh position is checked inside the Ledger.
export async function planMappingActivation(
  registry: DomainLedgerRegistry,
  context: LedgerOperationContext,
  review: InventoryReview,
  reviewedPosition: number,
) {
  const mapping = landscapeMappingSchema.parse(review.mapping);
  if (!Number.isSafeInteger(reviewedPosition) || reviewedPosition < 0) throw new Error('Invalid reviewed Ledger position');
  if (review.candidates.length === 0 || review.candidates.some((candidate) => candidate.status !== 'review-required')) throw new Error('Mapping candidates require conflict resolution');
  const identities = new Set(review.records.map((record) => record.sourceId));
  if (identities.size !== review.records.length || review.candidates.some((candidate) => !identities.has(candidate.sourceId))) throw new Error('Candidate source unavailable');
  const candidates = reviewMappingCandidates(review.candidates);
  if (candidates.some((candidate) => candidate.status !== 'review-required')) throw new Error('Mapping candidates require conflict resolution');
  const intent = {
    kind: 'CreateNode',
    payload: {
      node_id: mapping.id,
      title: 'Landscape Mapping ' + mapping.version,
      meta: { kind: 'landscape-mapping', mapping, candidates: candidates.map(({ sourceId, targetId }) => ({ sourceId, targetId })) },
    },
  };
  const result = await registry.route(mapping.target.ledger, 'plan', { expected_position: reviewedPosition, intents: [intent] }, context);
  if (!result.ok) return result;
  const plan = z.object({ id: z.string().min(1), hash: z.string().min(1), asof_seq: z.literal(reviewedPosition) }).passthrough().parse(result.value);
  return { ok: true as const, value: plan };
}
