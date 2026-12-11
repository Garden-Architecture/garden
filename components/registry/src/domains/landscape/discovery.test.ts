import { describe, expect, it, vi } from 'vitest';
import type { DomainLedgerRegistry } from '../../core/ledgers/registry.js';
import type { LedgerOperationContext } from '../../core/ledgers/contract.js';
import { discoverInventory, planMappingActivation } from './discovery.js';

const mapping = {
  id: 'mapping:inventory', version: '1', purpose: 'Review application status',
  source: { system: 'inventory', authority: 'source-owner', identifierField: 'id' },
  target: { ledger: 'work', resourceType: 'application', authority: 'garden-owner' },
  direction: 'read-only', fields: [{ source: 'status', target: 'status', meaning: 'Reported status', transformation: 'identity' }],
  freshness: { maximumAgeMs: 86400000 }, discrepancy: 'report',
};
const context: LedgerOperationContext = { actorId: 'participant', tenantId: 'tenant', namespaceId: 'work', correlationId: 'test', capabilities: [] };

describe('inventory discovery and provisional mapping plan', () => {
  it('keeps discovery read-only, retains ambiguity and requires an exact source position', async () => {
    const read = vi.fn().mockResolvedValue({ source: 'inventory', records: [{ id: 'external:a', fields: { status: 'active', secret: 'not mapped' } }] });
    const review = await discoverInventory(mapping, [{ sourceId: 'external:a', targetId: 'application:a' }], read);
    expect(review.records).toEqual([{ sourceId: 'external:a', fields: { status: 'active' } }]);
    expect(read).toHaveBeenCalledOnce();
    const route = vi.fn().mockResolvedValue({ ok: true, value: { id: 'plan:one', hash: 'hash', asof_seq: 3 } });
    const registry = { route } as unknown as DomainLedgerRegistry;
    expect(await planMappingActivation(registry, context, review, 3)).toMatchObject({ ok: true, value: { id: 'plan:one' } });
    expect(route).toHaveBeenCalledWith('work', 'plan', expect.objectContaining({ expected_position: 3 }), context);
    expect(route).toHaveBeenCalledTimes(1);
    const ambiguous = await discoverInventory(mapping, [{ sourceId: 'external:a', targetId: 'application:a' }, { sourceId: 'external:a', targetId: 'application:b' }], read);
    await expect(planMappingActivation(registry, context, ambiguous, 3)).rejects.toThrow('conflict');
    expect(route).toHaveBeenCalledTimes(1);
  });

  it('rejects source substitution, duplicates, missing fields and plan basis mismatch', async () => {
    await expect(discoverInventory(mapping, [], async () => ({ source: 'other', records: [] }))).rejects.toThrow('identity');
    await expect(discoverInventory(mapping, [], async () => ({ source: 'inventory', records: [{ id: 'a', fields: {} }] }))).rejects.toThrow('field');
    await expect(discoverInventory(mapping, [], async () => ({ source: 'inventory', records: [{ id: 'a', fields: { status: 1 } }, { id: 'a', fields: { status: 1 } }] }))).rejects.toThrow('Duplicate');
    const review = await discoverInventory(mapping, [{ sourceId: 'a', targetId: 'b' }], async () => ({ source: 'inventory', records: [{ id: 'a', fields: { status: 1 } }] }));
    const registry = { route: vi.fn().mockResolvedValue({ ok: true, value: { id: 'plan', hash: 'hash', asof_seq: 4 } }) } as unknown as DomainLedgerRegistry;
    await expect(planMappingActivation(registry, context, review, 3)).rejects.toThrow();
  });
});
