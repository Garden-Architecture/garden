import type { Finding, LedgerAuthority } from './contracts.js';

export interface EvidenceFreshnessContext {
  subject: string;
  source: {
    authority: LedgerAuthority;
    position: number;
    status: 'complete' | 'incomplete' | 'unavailable' | 'restricted';
  };
  evidence?: { reference: string; reviewedAt: string };
  evaluatedAt: string;
  reviewIntervalMs: number;
}

// The caller supplies an authorised Decision evidence view and an explicit
// evaluation clock. Recorded Ledger time and review time have different roles.
export function evaluateEvidenceFreshness(context: EvidenceFreshnessContext): Finding {
  const base: Finding = {
    scope: { subject: context.subject, authority: context.source.authority },
    temporalBasis: { recordedPosition: context.source.position },
    evidence: [],
    limitations: ['The review interval and evaluation time are supplied by the caller.'],
    evaluator: { id: 'decision.evidence-freshness', version: '1' },
    provenance: { sourceAuthority: context.source.authority, sourcePosition: context.source.position },
    assessment: 'not-evaluated',
    explanation: 'Evidence freshness has not been evaluated.',
  };
  if (context.source.status === 'restricted') return { ...base, assessment: 'outside-authority', explanation: 'Evidence is restricted.' };
  if (context.source.status === 'unavailable') return { ...base, assessment: 'unavailable-information', explanation: 'Evidence is unavailable.' };
  if (context.source.status === 'incomplete' || !context.evidence) return { ...base, assessment: 'incomplete-information', explanation: 'The evidence view is incomplete.' };
  const reviewed = Date.parse(context.evidence.reviewedAt);
  const evaluated = Date.parse(context.evaluatedAt);
  if (!context.evidence.reference || !Number.isFinite(reviewed) || !Number.isFinite(evaluated) || !Number.isSafeInteger(context.reviewIntervalMs) || context.reviewIntervalMs <= 0 || reviewed > evaluated) {
    return { ...base, explanation: 'Evidence review time or review policy is invalid.' };
  }
  const evidence = [{ authority: context.source.authority, recordedPosition: context.source.position, reference: context.evidence.reference, description: 'Decision evidence review' }];
  if (evaluated - reviewed > context.reviewIntervalMs) {
    return { ...base, assessment: 'potential-incoherence', evidence, explanation: 'Decision evidence is past its configured review interval.' };
  }
  return { ...base, assessment: 'no-identified-incoherence', evidence, explanation: 'Decision evidence is within its configured review interval.' };
}
