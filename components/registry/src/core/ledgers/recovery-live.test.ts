import { describe, expect, it } from 'vitest';
import { Pool } from 'pg';
import { domainLedgerManifestSchema } from '../extensions/manifest.js';
import { DomainLedgerRegistry } from './registry.js';
import { HttpPostgresLedgerAdapter } from './http-postgres-adapter.js';
import { RuntimeWriteCoordinator } from '../runtime-store/write-coordinator.js';
import { PostgresStaging } from '../runtime-store/postgres-staging.js';

const phase = process.env.GA_RECOVERY_PHASE;
describe.skipIf(!phase)('commit before confirmation recovery', () => {
  it('persists uncertainty across a process restart and reconciles against the Ledger', async () => {
    const dsn = new URL(process.env.GA_RUNTIME_DB!);
    const schema = dsn.searchParams.get('search_path');
    if (!schema || !/^ga_test_[a-f0-9]+$/.test(schema) || dsn.hostname !== '127.0.0.1' || dsn.pathname !== '/garden_test') throw new Error('Refusing non-synthetic staging database');
    dsn.searchParams.delete('search_path');
    const pool = new Pool({ connectionString: dsn.toString(), options: `-c search_path=${schema}` });
    const manifest = domainLedgerManifestSchema.parse({ kind: 'domain-ledger', contractVersion: '1', ledgerId: 'target', displayName: 'Target', version: '1.0.0', schemaVersion: '1.0.0', purpose: 'Synthetic', ownedResourceTypes: ['node'] });
    const registry = new DomainLedgerRegistry();
    registry.install(new HttpPostgresLedgerAdapter(manifest, process.env.GA_TEST_API!, async () => process.env.GA_TEST_TOKEN!));
    const context = { actorId: 'untrusted-spoof', tenantId: 'tenant.test', namespaceId: 'synthetic', correlationId: 'synthetic', capabilities: [] };
    const request = { plan_id: process.env.GA_PLAN_ID, plan_hash: process.env.GA_PLAN_HASH, approval_id: 'decision:recovery' };
    try {
      const staging = new PostgresStaging(pool);
      await staging.install();
      if (phase === 'dispatch') {
        const coordinator = new RuntimeWriteCoordinator(staging);
        const input = { action: 'proposal.create', online: true, event: { type: 'recovery-test', ledgerId: 'target', idempotencyKey: 'recovery-key', payload: { plan_id: request.plan_id, plan_hash: request.plan_hash } } };
        const [staged, duplicate] = await Promise.all([coordinator.write(input), coordinator.write(input)]);
        if (!staged.ok || !duplicate.ok) throw new Error('Staging failed');
        expect(duplicate.status.eventId).toBe(staged.status.eventId);
        await expect(coordinator.write({ ...input, event: { ...input.event, payload: { ...input.event.payload, plan_hash: 'changed' } } })).rejects.toThrow(/Idempotency/);
        expect(await staging.beginAttempt(staged.status.eventId)).toBe(true);
        expect((await registry.route('target', 'apply', request, context)).ok).toBe(false); // response dropped after commit
        expect(await staging.getWriteStatus(staged.status.eventId)).toMatchObject({ state: 'unknown', attemptCount: 1 });
        return; // This process exits without recording confirmation.
      }
      const rows = await pool.query<{ id: string }>("SELECT id FROM runtime_staging WHERE event_type='recovery-test'");
      expect(rows.rowCount).toBe(1);
      const id = rows.rows[0]!.id;
      expect(await staging.getWriteStatus(id)).toMatchObject({ state: 'unknown', attemptCount: 1 });
      expect(await staging.beginAttempt(id)).toBe(false); // no automatic duplicate dispatch
      const retried = await registry.route('target', 'apply', request, context);
      expect(retried).toMatchObject({ ok: true, value: { plan_id: request.plan_id, plan_hash: request.plan_hash, id: expect.any(String) } }); // original receipt, no new effect
      expect(await staging.getWriteStatus(id)).toMatchObject({ state: 'unknown' });
      const lookup = async (planId: string) => {
        const reply = await registry.route('target', 'history', { plan_id: planId }, context);
        if (!reply.ok) throw new Error('Authority unavailable');
        return reply.value;
      };
      await Promise.all([staging.reconcile(id, lookup), staging.reconcile(id, lookup)]);
      await staging.reconcile(id, lookup);
      expect(await staging.getWriteStatus(id)).toMatchObject({ state: 'confirmed', attemptCount: 1, sovereignEventId: expect.any(String) });
    } finally { await pool.end(); }
  });
});
