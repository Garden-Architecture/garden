import { describe, expect, it } from 'vitest';
import { evaluateEvidenceFreshness, type EvidenceFreshnessContext } from './evidence-freshness.js';

describe('Decision evidence freshness', () => {
  const context: EvidenceFreshnessContext = {
    subject: 'decision:customer-access',
    source: { authority: { tenant: 'synthetic.test', ledger: 'decision' }, position: 4, status: 'complete' },
    evidence: { reference: 'evidence:review', reviewedAt: '2026-01-01T00:00:00Z' },
    evaluatedAt: '2026-01-03T00:00:00Z',
    reviewIntervalMs: 86400000,
  };

  it('uses the explicit evaluation clock and retains evidence provenance', () => {
    expect(evaluateEvidenceFreshness(context)).toMatchObject({
      assessment: 'potential-incoherence',
      evidence: [{ reference: 'evidence:review', recordedPosition: 4 }],
    });
    expect(evaluateEvidenceFreshness({ ...context, evaluatedAt: '2026-01-02T00:00:00Z' }).assessment).toBe('no-identified-incoherence');
    expect(evaluateEvidenceFreshness({ ...context, evaluatedAt: '2025-12-31T00:00:00Z' }).assessment).toBe('not-evaluated');
  });

  it('does not disclose evidence or infer freshness when authority is incomplete', () => {
    for (const [status, assessment] of [['restricted', 'outside-authority'], ['unavailable', 'unavailable-information'], ['incomplete', 'incomplete-information']] as const) {
      expect(evaluateEvidenceFreshness({ ...context, source: { ...context.source, status } })).toMatchObject({ assessment, evidence: [] });
    }
    expect(evaluateEvidenceFreshness({ ...context, evidence: undefined }).assessment).toBe('incomplete-information');
    expect(evaluateEvidenceFreshness({ ...context, reviewIntervalMs: 0 }).assessment).toBe('not-evaluated');
  });
});
