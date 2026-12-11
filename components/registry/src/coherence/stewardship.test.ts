import { describe, expect, it } from 'vitest';
import { evaluateStewardship, type StewardshipContext } from './stewardship.js';

describe('configured stewardship evaluation', () => {
  const context: StewardshipContext = { scope: 'product:one', expected: true, source: { authority: { tenant: 'tenant.test', ledger: 'work' }, position: 7, status: 'complete' }, relationships: [] };
  it('distinguishes no identified issue from an unconfigured rule', () => {
    expect(evaluateStewardship({ ...context, relationships: [{ link_id: 'rel:one', from_node_id: 'product:one', to_node_id: 'person:one', type: 'stewarded-by' }] })).toMatchObject({ assessment: 'no-identified-incoherence', evidence: [{}, { reference: 'rel:one' }] });
    expect(evaluateStewardship({ ...context, expected: false })).toMatchObject({ assessment: 'not-evaluated' });
  });
  it('distinguishes incomplete, unavailable and restricted information without inventing absence', () => {
    for (const [status, assessment] of [['incomplete', 'incomplete-information'], ['unavailable', 'unavailable-information'], ['restricted', 'outside-authority']] as const) {
      expect(evaluateStewardship({ ...context, source: { ...context.source, status } })).toMatchObject({ assessment, temporalBasis: { recordedPosition: 7 } });
    }
    expect(evaluateStewardship(context)).toMatchObject({ assessment: 'potential-incoherence', evaluator: { version: '1' }, provenance: { sourcePosition: 7 } });
    expect(evaluateStewardship({ ...context, source: { ...context.source, effectiveAt: '2030-01-01T00:00:00Z' } })).toMatchObject({ assessment: 'not-evaluated', evidence: [] });
    expect(evaluateStewardship({ ...context, source: { ...context.source, status: 'restricted' } }).evidence).toEqual([]);
  });
});
