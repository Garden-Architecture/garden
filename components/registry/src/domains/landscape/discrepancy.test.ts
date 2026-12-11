import { describe, expect, it } from 'vitest';
import { compareApplicationStatus } from './discrepancy.js';

describe('independent application observations', () => {
  const input = {
    garden: { authority: { tenant: 'synthetic', ledger: 'work' }, position: 5, reference: 'observation:garden', applicationId: 'application:a', status: 'degraded' },
    external: { source: 'inventory', sourceId: 'external:a', mappingId: 'mapping:a', mappingVersion: '1', observedAt: '2026-01-01T00:00:00Z', status: 'available' },
    expected: { applicationId: 'application:a', source: 'inventory', sourceId: 'external:a', mappingId: 'mapping:a', mappingVersion: '1' },
    evaluatedAt: '2026-01-02T00:00:00Z', maximumAgeMs: 86400000,
  };

  it('retains both source references and reports disagreement independently', () => {
    expect(compareApplicationStatus(input)).toMatchObject({
      assessment: 'discrepancy',
      evidence: { garden: { position: 5, status: 'degraded' }, external: { sourceId: 'external:a', status: 'available' } },
    });
    expect(compareApplicationStatus({ ...input, external: { ...input.external, status: 'degraded' } }).assessment).toBe('matching');
    expect(compareApplicationStatus({ ...input, evaluatedAt: '2026-01-03T00:00:00Z' }).assessment).toBe('stale');
  });

  it('fails closed for substituted identity and invalid freshness time', () => {
    expect(() => compareApplicationStatus({ ...input, external: { ...input.external, sourceId: 'external:b' } })).toThrow('identity');
    expect(() => compareApplicationStatus({ ...input, evaluatedAt: '2025-01-01T00:00:00Z' })).toThrow('time');
  });
});
