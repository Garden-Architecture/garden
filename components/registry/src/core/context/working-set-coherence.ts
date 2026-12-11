import type { Assessment } from '../../coherence/contracts.js';

export type WorkingSetSourceState = 'fresh' | 'stale' | 'unavailable' | 'restricted';

export interface WorkingSetCoherenceInput {
  subject: string;
  authority: { tenant: string; ledger: string };
  state: WorkingSetSourceState;
  position?: number;
}

export interface WorkingSetFinding {
  assessment: Assessment;
  scope: { subject: string; authority: { tenant: string; ledger: string } };
  sourceState: WorkingSetSourceState;
  recordedPosition?: number;
  evidence: [];
  evaluator: { id: 'context.working-set'; version: '1' };
  limitations: string[];
  explanation: string;
}

export function evaluateWorkingSet(input: WorkingSetCoherenceInput): WorkingSetFinding {
  const assessment = input.state === 'fresh'
    ? 'no-identified-incoherence'
    : input.state === 'restricted'
      ? 'outside-authority'
      : input.state === 'unavailable'
        ? 'unavailable-information'
        : 'incomplete-information';
  return {
    assessment,
    scope: { subject: input.subject, authority: input.authority },
    sourceState: input.state,
    ...(input.position === undefined ? {} : { recordedPosition: input.position }),
    evidence: [],
    evaluator: { id: 'context.working-set', version: '1' },
    limitations: ['This local finding evaluates context completeness, not the truth or authority of the cached bytes.'],
    explanation: input.state === 'fresh'
      ? 'The working set was rebuilt from an authenticated Ledger position in this process.'
      : input.state === 'restricted'
        ? 'Current Ledger authority was denied; cached context is withheld.'
        : input.state === 'unavailable'
          ? 'No authoritative position is currently available and no local working set can be used.'
          : 'The retained local working set has not been verified against current authority in this process.',
  };
}
