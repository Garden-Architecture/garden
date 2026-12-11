import { describe, expect, it } from 'vitest';
import { auditInitialIntents, prepareInitialLoad } from './identity-audit.js';

describe('initial-load identity audit', () => {
  const intents = Array.from({length: 513}, (_, i) => ({ kind: 'CreateNode', payload: { node_id: `node:${i}` } }));
  it('covers multiple chunks at one authority and history position', async () => {
    let calls = 0;
    const adapter = { async auditIdentities(input: unknown) { calls++; const { candidates } = input as { candidates: Array<{kind:string;id:string}> }; return { ok: true as const, value: { authority: { tenant: 'test', ledger: 'product' }, position: 7, entries: candidates.map((x) => ({...x, seenInHistory: x.id === 'node:0'})) } }; } };
    const result = await auditInitialIntents(adapter, intents, 'test');
    expect(calls).toBe(2); expect(result.entries).toHaveLength(513); expect(result.entries[0]!.seenInHistory).toBe(true);
  });
  it('fails closed if history changes between chunks or identities repeat', async () => {
    let calls = 0;
    const adapter = { async auditIdentities(input: unknown) { const { candidates } = input as { candidates: Array<{kind:string;id:string}> }; return { ok: true as const, value: { authority: { tenant: 'test', ledger: 'product' }, position: ++calls, entries: candidates.map((x) => ({...x, seenInHistory: false})) } }; } };
    await expect(auditInitialIntents(adapter, intents, 'test')).rejects.toThrow('position changed');
    await expect(auditInitialIntents(adapter, [intents[0], intents[0]], 'test')).rejects.toThrow('Duplicate');
  });
  it('prepares only an absent identity set at the audited plan basis', async () => {
    let alreadySeen = false, basis = 7, plans = 0, mismatch = false;
    const adapter = {
      async auditIdentities(input: unknown) { const { candidates } = input as { candidates: Array<{kind:string;id:string}> }; return { ok: true as const, value: { authority: { tenant: 'test', ledger: 'product' }, position: 7, entries: candidates.map((x) => ({...x, seenInHistory: alreadySeen})) } }; },
      async plan(input: unknown) { plans++; return { ok: true as const, value: { id: 'plan:1', hash: 'hash', asof_seq: basis, intents: mismatch ? [] : (input as { intents: unknown[] }).intents } }; },
    };
    const context = { actorId: '', tenantId: 'test', namespaceId: 'product', correlationId: 'test', capabilities: [] };
    const prepared = await prepareInitialLoad(adapter, [intents[0]], context);
    expect(prepared.plan.id).toBe('plan:1');
    alreadySeen = true;
    await expect(prepareInitialLoad(adapter, [intents[0]], context)).rejects.toThrow('already occur');
    expect(plans).toBe(1);
    alreadySeen = false; basis = 8;
    await expect(prepareInitialLoad(adapter, [intents[0]], context)).rejects.toThrow('unapproved plan retained');
    basis = 7; mismatch = true;
    await expect(prepareInitialLoad(adapter, [intents[0]], context)).rejects.toThrow('does not match requested intents');
  });
});
