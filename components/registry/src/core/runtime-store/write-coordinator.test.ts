import { describe, expect, it } from 'vitest';
import { RuntimeWriteCoordinator, type RuntimeLedgerStore } from './write-coordinator.js';

describe('runtime write boundary', () => {
  it('records provisional drafts and denies effects when authority is offline', async () => {
    let appends = 0;
    const store: RuntimeLedgerStore = {
      async appendEvent() { appends++; return { id: 'draft', timestamp: '2026-01-01T00:00:00Z' }; },
      async getWriteStatus(id) { return { eventId: id, operationId: 'op', ledgerId: 'test', state: 'provisional', attemptCount: 0 }; },
    };
    const coordinator = new RuntimeWriteCoordinator(store);
    expect(await coordinator.write({ action: 'proposal.create', online: false, event: { type: 'draft', payload: {} } })).toMatchObject({ ok: true, status: { state: 'provisional' } });
    expect(await coordinator.write({ action: 'external-effect.deploy', online: false, event: { type: 'effect', payload: {} } })).toMatchObject({ ok: false, reason: 'authority-unavailable' });
    expect(appends).toBe(1);
  });
});
