import { randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import type { RuntimeLedgerEventInput, RuntimeLedgerStore } from './write-coordinator.js';
import type { RuntimeWriteStatus } from './contracts.js';

// This replaceable Runtime Store persists staging only. It never asserts that
// a provisional write is an authoritative Ledger fact.
export class PostgresStaging implements RuntimeLedgerStore {
  constructor(private readonly pool: Pool) {}
  async install(): Promise<void> {
    await this.pool.query(`CREATE TABLE IF NOT EXISTS runtime_staging (
      id text PRIMARY KEY, ledger_id text NOT NULL, event_type text NOT NULL,
      payload jsonb NOT NULL, state text NOT NULL CHECK (state IN ('provisional','unknown','confirmed')),
      sovereign_operation_id text,
      attempt_count integer NOT NULL DEFAULT 0,
      idempotency_key text,
      created_at timestamptz NOT NULL DEFAULT clock_timestamp())`);
    await this.pool.query('ALTER TABLE runtime_staging ADD COLUMN IF NOT EXISTS attempt_count integer NOT NULL DEFAULT 0');
    await this.pool.query('ALTER TABLE runtime_staging ADD COLUMN IF NOT EXISTS idempotency_key text');
    await this.pool.query('CREATE UNIQUE INDEX IF NOT EXISTS runtime_staging_retry_key ON runtime_staging(ledger_id,idempotency_key)');
  }
  async appendEvent(event: RuntimeLedgerEventInput): Promise<{ id: string; timestamp: string }> {
    if (!event.ledgerId || !event.type || event.status !== 'provisional') throw new Error('Invalid provisional event');
    const id = `staged:${randomUUID()}`;
    if (event.idempotencyKey !== undefined && (!event.idempotencyKey || event.idempotencyKey.length > 256)) throw new Error('Invalid idempotency key');
    const result = await this.pool.query<{ id: string; created_at: Date }>(`INSERT INTO runtime_staging(id,ledger_id,event_type,payload,state,idempotency_key) VALUES($1,$2,$3,$4,$5,$6)
      ON CONFLICT (ledger_id,idempotency_key) DO UPDATE SET id=runtime_staging.id
      WHERE runtime_staging.event_type=EXCLUDED.event_type AND runtime_staging.payload=EXCLUDED.payload
      RETURNING id,created_at`, [id, event.ledgerId, event.type, JSON.stringify(event.payload), 'provisional', event.idempotencyKey ?? null]);
    const row = result.rows[0];
    if (!row) throw new Error('Idempotency key reused with different payload');
    return { id: row.id, timestamp: row.created_at.toISOString() };
  }
  async getWriteStatus(id: string): Promise<RuntimeWriteStatus | undefined> {
    const result = await this.pool.query<{ id: string; ledger_id: string; state: 'provisional' | 'unknown' | 'confirmed'; sovereign_operation_id: string | null; attempt_count: number }>('SELECT id,ledger_id,state,sovereign_operation_id,attempt_count FROM runtime_staging WHERE id=$1', [id]);
    const row = result.rows[0];
    return row ? { eventId: row.id, operationId: row.id, ledgerId: row.ledger_id, state: row.state, attemptCount: row.attempt_count, ...(row.sovereign_operation_id ? { sovereignEventId: row.sovereign_operation_id } : {}) } : undefined;
  }
  // Persist uncertainty before crossing the external effect boundary. Only the
  // caller that wins this transition may dispatch the first attempt.
  async beginAttempt(id: string): Promise<boolean> {
    const result = await this.pool.query("UPDATE runtime_staging SET state='unknown',attempt_count=attempt_count+1 WHERE id=$1 AND state='provisional'", [id]);
    return result.rowCount === 1;
  }
  // The resolver must query an authenticated authoritative Ledger service.
  async reconcile(id: string, resolve: (planId: string) => Promise<unknown>): Promise<void> {
    const staged = await this.pool.query<{ payload: { plan_id?: string; plan_hash?: string }; state: string }>("SELECT payload,state FROM runtime_staging WHERE id=$1", [id]);
    const row = staged.rows[0];
    if (row?.state === 'confirmed') return; // Repeating an already completed reconciliation is a no-op.
    const payload = row?.payload;
    if (row?.state !== 'unknown' || !payload?.plan_id || !payload.plan_hash) throw new Error('Missing reconciliation identity');
    const op = await resolve(payload.plan_id) as { id?: unknown; plan_id?: unknown; plan_hash?: unknown };
    if (typeof op?.id !== 'string' || !op.id || op.plan_id !== payload.plan_id || op.plan_hash !== payload.plan_hash) throw new Error('Unverified authoritative outcome');
    const updated = await this.pool.query("UPDATE runtime_staging SET state='confirmed',sovereign_operation_id=$2 WHERE id=$1 AND state='unknown'", [id, op.id]);
    if (updated.rowCount !== 1) {
      const current = await this.pool.query<{ state: string; sovereign_operation_id: string | null }>('SELECT state,sovereign_operation_id FROM runtime_staging WHERE id=$1', [id]);
      if (current.rows[0]?.state !== 'confirmed' || current.rows[0]?.sovereign_operation_id !== op.id) throw new Error('Staging state changed');
    }
  }

}
