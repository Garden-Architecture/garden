import { z } from 'zod';
import type { Finding, LedgerAuthority } from '../../coherence/contracts.js';

const sourceSchema = z.object({
  authority: z.object({ tenant: z.string().min(1), ledger: z.string().min(1) }).strict(),
  position: z.number().int().nonnegative().safe(),
  status: z.enum(['complete', 'incomplete', 'unavailable', 'restricted']),
}).strict();

const observationSchema = z.object({
  source: z.string().min(1),
  sourceId: z.string().min(1),
  mappingId: z.string().min(1),
  mappingVersion: z.string().min(1),
  connectionId: z.string().min(1),
  connectionPosition: z.number().int().positive().safe().optional(),
  observedAt: z.string().datetime({ offset: true }),
  status: z.string().min(1),
}).strict();

export interface ExternalAvailabilityContext {
  scope: string;
  source: { authority: LedgerAuthority; position: number; status: 'complete' | 'incomplete' | 'unavailable' | 'restricted' };
  observation?: { source: string; sourceId: string; mappingId: string; mappingVersion: string; connectionId: string; connectionPosition?: number; observedAt: string; status: string };
  expected: { source: string; sourceId: string; mappingId: string; mappingVersion: string; connectionId: string };
  evaluatedAt: string;
  maximumAgeMs: number;
}

// Retains the last observation while the source is unavailable or restricted,
// and reports only the uncertainty the caller may disclose. It never writes.
export function evaluateExternalObservation(input: ExternalAvailabilityContext): Finding {
  const source = sourceSchema.parse(input.source);
  const base: Finding = {
    scope: { subject: input.scope, authority: source.authority },
    temporalBasis: { recordedPosition: source.position },
    evidence: [],
    limitations: ['The evaluator relies on the caller-supplied observation and disclosure scope.', 'It does not contact or write to the external source.'],
    evaluator: { id: 'landscape.external-observation', version: '1' },
    provenance: { sourceAuthority: source.authority, sourcePosition: source.position },
    assessment: 'not-evaluated',
    explanation: 'The external observation has not been evaluated.',
  };
  if (source.status === 'restricted') return { ...base, assessment: 'outside-authority', explanation: 'The participant cannot read the external observation.' };
  if (source.status === 'unavailable') return { ...base, assessment: 'unavailable-information', explanation: 'The external observation source is unavailable.' };
  if (source.status === 'incomplete') return { ...base, assessment: 'incomplete-information', explanation: 'The supplied external observation view is incomplete.' };
  const observation = observationSchema.parse(input.observation);
  const evaluatedAt = Date.parse(input.evaluatedAt);
  const observedAt = Date.parse(observation.observedAt);
  if (!Number.isFinite(evaluatedAt) || !Number.isSafeInteger(input.maximumAgeMs) || input.maximumAgeMs <= 0) throw new Error('Invalid observation time or freshness policy');
  if (observation.source !== input.expected.source || observation.sourceId !== input.expected.sourceId || observation.mappingId !== input.expected.mappingId || observation.mappingVersion !== input.expected.mappingVersion || observation.connectionId !== input.expected.connectionId) throw new Error('Observation identity mismatch');
  const evidence = [{ authority: source.authority, recordedPosition: source.position, reference: observation.sourceId, description: 'Recorded external observation' }];
  if (observedAt > evaluatedAt) return { ...base, assessment: 'temporal-discrepancy', evidence, explanation: 'The external observation is dated after the review time.' };
  if (evaluatedAt - observedAt > input.maximumAgeMs) return { ...base, assessment: 'temporal-discrepancy', evidence, explanation: 'The latest external observation is older than the review threshold.' };
  return { ...base, assessment: 'no-identified-incoherence', evidence, explanation: 'A current, identity-verified external observation is available.' };
}
