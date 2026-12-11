import { describe, expect, it } from 'vitest';
import { evaluateExternalObservation, type ExternalAvailabilityContext } from './availability.js';

describe('external observation availability', () => {
  const authority = { tenant: 'synthetic.test', ledger: 'target' };
  const observation = { source: 'inventory', sourceId: 'external:access', mappingId: 'mapping:inventory', mappingVersion: '1', connectionId: 'connection:inventory', observedAt: '2026-01-01T00:00:00Z', status: 'available' };
  const expected = { source: 'inventory', sourceId: 'external:access', mappingId: 'mapping:inventory', mappingVersion: '1', connectionId: 'connection:inventory' };
  const base: ExternalAvailabilityContext = { scope: 'synthetic:application', source: { authority, position: 3, status: 'complete' }, observation, expected, evaluatedAt: '2026-01-02T00:00:00Z', maximumAgeMs: 86400000 };
  it('reports a current observation and a stale one without fabricating absence', () => {
    expect(evaluateExternalObservation(base)).toMatchObject({ assessment: 'no-identified-incoherence' });
    expect(evaluateExternalObservation({ ...base, evaluatedAt: '2026-01-03T00:00:00Z' })).toMatchObject({ assessment: 'temporal-discrepancy', evidence: [{ reference: 'external:access' }] });
    expect(evaluateExternalObservation({ ...base, evaluatedAt: '2025-12-31T00:00:00Z' })).toMatchObject({ assessment: 'temporal-discrepancy', explanation: 'The external observation is dated after the review time.' });
  });
  it('retains uncertainty without evidence when unavailable or restricted', () => {
    expect(evaluateExternalObservation({ ...base, source: { authority, position: 3, status: 'unavailable' } })).toMatchObject({ assessment: 'unavailable-information', evidence: [] });
    expect(evaluateExternalObservation({ ...base, source: { authority, position: 3, status: 'restricted' } })).toMatchObject({ assessment: 'outside-authority', evidence: [] });
    expect(evaluateExternalObservation({ ...base, source: { authority, position: 3, status: 'incomplete' } })).toMatchObject({ assessment: 'incomplete-information' });
  });
  it('fails closed on substituted identity or a missing observation', () => {
    expect(() => evaluateExternalObservation({ ...base, observation: { ...observation, connectionId: 'connection:other' } })).toThrow('identity');
    expect(() => evaluateExternalObservation({ ...base, observation: undefined })).toThrow();
  });
});
