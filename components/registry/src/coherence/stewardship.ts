import type { Finding, LedgerAuthority } from './contracts.js';

// This Work-specific rule is conditional on a configured expectation. The
// caller supplies a disclosure-scoped view; no hidden records are inferred.
export interface StewardshipContext {
  scope: string;
  expected: boolean;
  source: { authority: LedgerAuthority; position: number; status: 'complete' | 'incomplete' | 'unavailable' | 'restricted'; knowledgeAt?: string; effectiveAt?: string };
  relationships: Array<{ link_id: string; from_node_id: string; to_node_id: string; type: string }>;
}
export function evaluateStewardship(context: StewardshipContext): Finding {
  const base = {
    scope: { subject: context.scope, authority: context.source.authority },
    temporalBasis: { recordedPosition: context.source.position, ...(context.source.knowledgeAt ? { knowledgeAt: context.source.knowledgeAt } : {}), ...(context.source.effectiveAt ? { effectiveAt: context.source.effectiveAt } : {}) },
    evidence: [{ authority: context.source.authority, recordedPosition: context.source.position, description: 'Supplied relationship view' }],
    limitations: ['Source completeness and disclosure scope are supplied by the caller.', 'The evaluator does not verify the steward endpoint or execution authority.'],
    evaluator: { id: 'work.stewardship-required', version: '1' },
    provenance: { sourceAuthority: context.source.authority, sourcePosition: context.source.position },
  };
  if (!context.expected) return { ...base, assessment: 'not-evaluated', explanation: 'No stewardship expectation is configured.' };
  if (context.source.knowledgeAt || context.source.effectiveAt) return { ...base, assessment: 'not-evaluated', evidence: [], limitations: [...base.limitations, 'Knowledge-time and effective-time evaluation is not implemented.'], explanation: 'The requested temporal interpretation is not yet supported.' };
  if (context.source.status === 'restricted') return { ...base, assessment: 'outside-authority', evidence: [], explanation: 'The participant cannot evaluate the complete scope.' };
  if (context.source.status === 'unavailable') return { ...base, assessment: 'unavailable-information', evidence: [], explanation: 'The source is unavailable.' };
  if (context.source.status === 'incomplete') return { ...base, assessment: 'incomplete-information', explanation: 'The supplied relationship view is incomplete.' };
  const match = context.relationships.find((r) => r.from_node_id === context.scope && r.type === 'stewarded-by');
  if (match) return { ...base, assessment: 'no-identified-incoherence', evidence: [...base.evidence, { authority: context.source.authority, recordedPosition: context.source.position, reference: match.link_id, description: 'Stewardship relationship' }], explanation: 'A stewardship relationship was found in the evaluated scope.' };
  return { ...base, assessment: 'potential-incoherence', explanation: 'The complete supplied view contains no stewardship relationship for the configured expectation.' };
}
