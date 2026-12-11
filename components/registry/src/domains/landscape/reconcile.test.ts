import { describe, expect, it } from 'vitest';
import { reconcileObservation } from './reconcile.js';

describe('external observation reconciliation', () => {
  const first = { source: 'inventory', sourceId: 'stable-id', revision: 1, name: 'Access', status: 'available', observedAt: '2026-01-01T00:00:00Z' };
  it('retains identity through rename and handles duplicate and out-of-order delivery', () => {
    expect(reconcileObservation(undefined, first)).toEqual({ state: 'accepted', observation: first });
    const renamed = { ...first, revision: 2, name: 'Customer Access' };
    expect(reconcileObservation(first, renamed)).toEqual({ state: 'accepted', observation: renamed });
    expect(reconcileObservation(renamed, first)).toEqual({ state: 'older', observation: renamed });
    expect(reconcileObservation(first, { ...first, observedAt: '2026-01-02T00:00:00Z' })).toEqual({ state: 'duplicate', observation: first });
  });
  it('retains the current observation on contradictory revision and rejects identity substitution', () => {
    expect(reconcileObservation(first, { ...first, status: 'offline' })).toEqual({ state: 'conflict', observation: first, conflictingObservation: { ...first, status: 'offline' } });
    expect(() => reconcileObservation(first, { ...first, sourceId: 'different' })).toThrow('identity');
    expect(() => reconcileObservation(first, { ...first, revision: -1 })).toThrow();
  });
});
