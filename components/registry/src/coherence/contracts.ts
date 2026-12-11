// Domain-neutral evaluation result. A result is derived, not a Ledger fact.
export type Assessment = 'established-incoherence' | 'potential-incoherence' | 'incomplete-information' | 'unavailable-information' | 'outside-authority' | 'temporal-discrepancy' | 'no-identified-incoherence' | 'not-evaluated';
export interface LedgerAuthority { tenant: string; ledger: string }
export interface EvaluationScope { subject: string; authority: LedgerAuthority }
export interface TemporalBasis { recordedPosition: number; knowledgeAt?: string; effectiveAt?: string }
export interface EvidenceReference { authority: LedgerAuthority; recordedPosition: number; reference?: string; description: string }
export interface Finding {
  assessment: Assessment;
  scope: EvaluationScope;
  temporalBasis: TemporalBasis;
  evidence: EvidenceReference[];
  limitations: string[];
  evaluator: { id: string; version: string };
  provenance: { sourceAuthority: LedgerAuthority; sourcePosition: number };
  explanation: string;
}
