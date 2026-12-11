import { z } from 'zod';

const gardenObservation = z.object({
  authority: z.object({ tenant: z.string().min(1), ledger: z.string().min(1) }).strict(),
  position: z.number().int().nonnegative().safe(),
  reference: z.string().min(1),
  applicationId: z.string().min(1),
  status: z.string().min(1),
}).strict();

const externalObservation = z.object({
  source: z.string().min(1),
  sourceId: z.string().min(1),
  mappingId: z.string().min(1),
  mappingVersion: z.string().min(1),
  observedAt: z.string().datetime({ offset: true }),
  connectionId: z.string().min(1).optional(),
  connectionPosition: z.number().int().positive().safe().optional(),
  status: z.string().min(1),
}).strict();

// Both inputs are observations with independently held authority. The mapping
// identity and source identity are explicit, and this evaluation writes neither.
export function compareApplicationStatus(input: {
  garden: unknown;
  external: unknown;
  expected: { applicationId: string; source: string; sourceId: string; mappingId: string; mappingVersion: string };
  evaluatedAt: string;
  maximumAgeMs: number;
}) {
  const garden = gardenObservation.parse(input.garden);
  const external = externalObservation.parse(input.external);
  if ((external.connectionId === undefined) !== (external.connectionPosition === undefined)) throw new Error('Incomplete connection provenance');
  const evaluationTime = Date.parse(input.evaluatedAt);
  const observationTime = Date.parse(external.observedAt);
  if (!Number.isFinite(evaluationTime) || !Number.isSafeInteger(input.maximumAgeMs) || input.maximumAgeMs <= 0 || observationTime > evaluationTime) throw new Error('Invalid observation time or freshness policy');
  if (garden.applicationId !== input.expected.applicationId || external.source !== input.expected.source || external.sourceId !== input.expected.sourceId || external.mappingId !== input.expected.mappingId || external.mappingVersion !== input.expected.mappingVersion) throw new Error('Observation identity mismatch');
  const evidence = {
    garden: { authority: garden.authority, position: garden.position, reference: garden.reference, status: garden.status },
    external: { source: external.source, sourceId: external.sourceId, mappingId: external.mappingId, mappingVersion: external.mappingVersion, observedAt: external.observedAt, status: external.status, ...(external.connectionId === undefined ? {} : { connectionId: external.connectionId }), ...(external.connectionPosition === undefined ? {} : { connectionPosition: external.connectionPosition }) },
  };
  if (evaluationTime - observationTime > input.maximumAgeMs) return { assessment: 'stale' as const, evidence };
  return { assessment: garden.status === external.status ? 'matching' as const : 'discrepancy' as const, evidence };
}
