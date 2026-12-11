import { z } from 'zod';

// A proposal describes semantic choices for review. Its presence in participant
// memory does not authorize a connection, an observation or a Ledger effect.
export const landscapeMappingSchema = z.object({
  id: z.string().min(1),
  version: z.string().min(1),
  source: z.object({ system: z.string().min(1), authority: z.string().min(1), identifierField: z.string().min(1) }).strict(),
  target: z.object({ ledger: z.string().min(1), resourceType: z.string().min(1), authority: z.string().min(1) }).strict(),
  direction: z.literal('read-only'),
  purpose: z.string().min(1),
  fields: z.array(z.object({
    source: z.string().min(1),
    target: z.string().min(1),
    meaning: z.string().min(1),
    transformation: z.literal('identity'),
  }).strict()).min(1),
  freshness: z.object({ maximumAgeMs: z.number().int().positive().safe() }).strict(),
  discrepancy: z.literal('report'),
}).strict().superRefine((mapping, context) => {
  for (const key of ['source', 'target'] as const) {
    const names = mapping.fields.map((field) => field[key]);
    if (new Set(names).size !== names.length) context.addIssue({ code: 'custom', message: `Duplicate ${key} field` });
  }
});

export type LandscapeMapping = z.infer<typeof landscapeMappingSchema>;

export interface MappingCandidate {
  sourceId: string;
  targetId: string;
}

// Dry-run candidates are derived review material. Duplicated source or target
// identities remain visible and cannot be treated as accepted correspondence.
export function reviewMappingCandidates(candidates: MappingCandidate[]) {
  const sourceCounts = new Map<string, number>();
  const targetCounts = new Map<string, number>();
  for (const candidate of candidates) {
    if (!candidate.sourceId.trim() || !candidate.targetId.trim()) throw new Error('Candidate identities are required');
    sourceCounts.set(candidate.sourceId, (sourceCounts.get(candidate.sourceId) ?? 0) + 1);
    targetCounts.set(candidate.targetId, (targetCounts.get(candidate.targetId) ?? 0) + 1);
  }
  return candidates.map((candidate) => ({
    ...candidate,
    status: sourceCounts.get(candidate.sourceId)! > 1 || targetCounts.get(candidate.targetId)! > 1 ? 'ambiguous' as const : 'review-required' as const,
  }));
}
