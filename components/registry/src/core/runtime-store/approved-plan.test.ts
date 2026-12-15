import { lstat, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LocalPlanStaging } from './local-plan-staging.js';

import { describe, expect, it } from 'vitest';
import { coordinateApprovedPlan, inspectApprovedPlan, type CoordinatedRuntimeStore, type LedgerRouter } from './approved-plan.js';
import type { RuntimeWriteStatus } from './contracts.js';

const context = { actorId: 'participant', tenantId: 'tenant', namespaceId: 'product', correlationId: 'test', capabilities: [] };
const request = { ledgerId: 'product', planId: 'plan:1', planHash: 'hash:1', approvalId: 'approval:1', context };
function fixture() {
  let state: RuntimeWriteStatus['state'] = 'provisional'; let operationId: string | undefined; let applyCalls = 0; let historyAllowed = true; let historyHash = request.planHash;
  const store: CoordinatedRuntimeStore = {
    async appendEvent() { return { id: 'staged:1', timestamp: '2026-01-01T00:00:00Z' }; },
    async getWriteStatus() { return { eventId: 'staged:1', operationId: 'staged:1', ledgerId: 'product', state, attemptCount: state === 'provisional' ? 0 : 1, ...(operationId ? { sovereignEventId: operationId } : {}) }; },
    async beginAttempt() { if (state !== 'provisional') return false; state = 'unknown'; return true; },
    async reconcile(_id, resolve) { if (state === 'confirmed') return; const op = await resolve(request.planId) as { id: string }; operationId = op.id; state = 'confirmed'; },
  };
  const router: LedgerRouter = { async route(_ledger, action) {
    if (action === 'apply') { applyCalls++; return { ok: false, error: { code: 'unavailable', message: 'response lost', retryable: true } }; }
    if (!historyAllowed) return { ok: false, error: { code: 'unavailable', message: 'unavailable', retryable: true } };
    return { ok: true, value: { id: 'op:1', plan_id: request.planId, plan_hash: historyHash } };
  } };
  return { store, router, get calls() { return applyCalls; }, denyHistory() { historyAllowed = false; }, wrongHash() { historyHash = 'other'; } };
}
describe('participant-side approved plan coordination', () => {
  it('lets an independent reader inspect an exact receipt without dispatching', async () => {
    const f = fixture();
    const other = { ...request, context: { ...context, actorId: 'other-participant' } };
    expect(await inspectApprovedPlan(f.router, other)).toEqual({ state: 'confirmed', operationId: 'op:1' });
    expect(f.calls).toBe(0);
    f.wrongHash();
    expect(await inspectApprovedPlan(f.router, other)).toEqual({ state: 'unknown' });
    f.denyHistory();
    expect(await inspectApprovedPlan(f.router, other)).toEqual({ state: 'unknown' });
    const restricted: LedgerRouter = { async route() { return { ok: false, error: { code: 'restricted', message: 'denied', retryable: false } }; } };
    expect(await inspectApprovedPlan(restricted, other)).toEqual({ state: 'restricted' });
    expect(f.calls).toBe(0);
  });
  it('reconciles a lost response through Ledger history without repeating the effect', async () => {
    const f = fixture();
    expect(await coordinateApprovedPlan(f.store, f.router, request)).toEqual({ state: 'confirmed', stagingId: 'staged:1', operationId: 'op:1' });
    expect(await coordinateApprovedPlan(f.store, f.router, request)).toMatchObject({ state: 'confirmed', operationId: 'op:1' });
    expect(f.calls).toBe(1);
    f.denyHistory();
    expect(await coordinateApprovedPlan(f.store, f.router, request)).toMatchObject({ state: 'unknown' });
  });
  it('keeps an outcome unknown if the authoritative receipt conflicts', async () => {
    const f = fixture(); f.wrongHash();
    expect(await coordinateApprovedPlan(f.store, f.router, request)).toEqual({ state: 'unknown', stagingId: 'staged:1' });
    expect((await f.store.getWriteStatus('staged:1'))?.state).toBe('unknown');
  });
});

it('retains an uncertain attempt across participant restarts and allows only one dispatch', async () => {
  const directory = await mkdtemp(join(await realpath(tmpdir()), 'garden-plan-staging-'));
  const marker = join(directory, '.garden-session-marker');
  await writeFile(marker, request.planId, { flag: 'wx' });
  try {
    const store = () => new LocalPlanStaging(directory, 'participant:one');
    let effects = 0;
    let readable = false;
    const router: LedgerRouter = { async route(_ledger, action) {
      if (action === 'apply') {
        effects++;
        throw new Error('Committed response lost');
      }
      if (!readable) return { ok: false, error: { code: 'restricted', message: 'History denied', retryable: false } };
      return { ok: true, value: { id: 'op:1', plan_id: request.planId, plan_hash: request.planHash } };
    } };
    const outcomes = await Promise.all([coordinateApprovedPlan(store(), router, request), coordinateApprovedPlan(store(), router, request)]);
    const first = outcomes[0];
    expect(outcomes).toEqual([first, first]);
    expect(first.state).toBe('unknown');
    expect(await store().getWriteStatus(first.stagingId)).toMatchObject({ state: 'unknown', attemptCount: 1 });
    await expect(coordinateApprovedPlan(store(), router, { ...request, planHash: 'changed' })).rejects.toThrow('different payload');
    expect(await new LocalPlanStaging(directory, 'participant:two').getWriteStatus(first.stagingId)).toBeUndefined();
    readable = true;
    expect(await coordinateApprovedPlan(store(), router, request)).toMatchObject({ state: 'confirmed', operationId: 'op:1' });
    expect(await store().getWriteStatus(first.stagingId)).toMatchObject({ state: 'confirmed', sovereignEventId: 'op:1' });
    readable = false;
    expect(await coordinateApprovedPlan(store(), router, request)).toEqual(first);
    expect(effects).toBe(1);

    const recovered = new LocalPlanStaging(directory, 'participant:three');
    const item = await recovered.appendEvent({ type: 'approved-plan', status: 'provisional', ledgerId: 'product', idempotencyKey: 'plan:stale', payload: { plan_id: 'plan:stale', plan_hash: 'hash:stale' } });
    expect(await recovered.beginAttempt(item.id)).toBe(true);
    const proof = { tenant: 'tenant', ledger: 'product', plan_id: 'plan:stale', plan_hash: 'hash:stale', state: 'stale-non-effect', basis: 3, position: 4 };
    await expect(recovered.reconcileStale(item.id, 'other-tenant', async () => proof)).rejects.toThrow('Unverified');
    await expect(recovered.reconcileStale(item.id, 'tenant', async () => ({ ...proof, position: 3 }))).rejects.toThrow();
    await recovered.reconcileStale(item.id, 'tenant', async () => proof);
    expect(await new LocalPlanStaging(directory, 'participant:three').getWriteStatus(item.id)).toMatchObject({ state: 'terminal-non-effect' });
    await expect(recovered.reconcile(item.id, async () => ({ id: 'op:conflict', plan_id: 'plan:stale', plan_hash: 'hash:stale' }))).rejects.toThrow('Conflicting');

    const race = await recovered.appendEvent({ type: 'approved-plan', status: 'provisional', ledgerId: 'product', idempotencyKey: 'plan:race', payload: { plan_id: 'plan:race', plan_hash: 'hash:race' } });
    expect(await recovered.beginAttempt(race.id)).toBe(true);
    const competing = await Promise.allSettled([
      recovered.reconcileStale(race.id, 'tenant', async () => ({ ...proof, plan_id: 'plan:race', plan_hash: 'hash:race' })),
      recovered.reconcile(race.id, async () => ({ id: 'op:race', plan_id: 'plan:race', plan_hash: 'hash:race' })),
    ]);
    expect(competing.filter((result) => result.status === 'fulfilled')).toHaveLength(1);
    expect(competing.filter((result) => result.status === 'rejected')).toHaveLength(1);
  } finally {
    const info = await lstat(directory);
    if (!info.isDirectory() || info.isSymbolicLink() || info.uid !== process.getuid?.() || await realpath(directory) !== directory || await readFile(marker, 'utf8') !== request.planId) {
      throw new Error('Unsafe test cleanup');
    }
    await rm(directory, { recursive: true });
  }
});
