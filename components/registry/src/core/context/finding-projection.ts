import type { Pool } from 'pg';
import type { Finding } from '../../coherence/contracts.js';
import type { SourceView } from './assemble.js';

export type FindingTransition = 'new' | 'outstanding' | 'changed' | 'resolved' | 'indeterminate';
// Derived Runtime Store projection only. The authoritative Ledgers and rule
// remain the source for re-evaluation; this table grants no domain authority.
export async function projectFinding(pool: Pool, finding: Finding, sources: SourceView[]): Promise<FindingTransition> {
  await pool.query(`CREATE TABLE IF NOT EXISTS runtime_findings (
    tenant_id text NOT NULL, ledger_id text NOT NULL, subject_id text NOT NULL, rule_id text NOT NULL,
    assessment text NOT NULL, evaluator_version text NOT NULL, sources jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(tenant_id,ledger_id,subject_id,rule_id))`);
  await pool.query('ALTER TABLE runtime_findings ADD COLUMN IF NOT EXISTS last_definite_assessment text');
  await pool.query('ALTER TABLE runtime_findings ADD COLUMN IF NOT EXISTS last_definite_evaluator_version text');
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const identity = [finding.scope.authority.tenant, finding.scope.authority.ledger, finding.scope.subject, finding.evaluator.id];
    // Serializes updates for this finding without implying cross-Ledger atomicity.
    await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [JSON.stringify(identity)]);
    const previous = await client.query<{ assessment: string; evaluator_version: string; last_definite_assessment: string | null; last_definite_evaluator_version: string | null }>('SELECT assessment,evaluator_version,last_definite_assessment,last_definite_evaluator_version FROM runtime_findings WHERE tenant_id=$1 AND ledger_id=$2 AND subject_id=$3 AND rule_id=$4 FOR UPDATE', identity);
    const row = previous.rows[0];
    const uncertainAssessments = ['incomplete-information', 'unavailable-information', 'outside-authority', 'not-evaluated'];
    // Rows created before these columns existed retain only their latest
    // assessment. Recover a definite one when it was not already overwritten.
    const prior = row?.last_definite_evaluator_version === finding.evaluator.version
      ? row.last_definite_assessment
      : row?.evaluator_version === finding.evaluator.version && !uncertainAssessments.includes(row.assessment)
        ? row.assessment
        : null;
    const uncertain = uncertainAssessments.includes(finding.assessment);
    let transition: FindingTransition;
    if (uncertain) transition = 'indeterminate';
    else if (!prior) transition = 'new';
    else if (finding.assessment === 'no-identified-incoherence' && ['potential-incoherence', 'established-incoherence'].includes(prior)) transition = 'resolved';
    else if (prior === finding.assessment) transition = 'outstanding';
    else transition = 'changed';
    const positions = sources.map(({ authority, purpose, state, position }) => ({ authority, purpose, state, ...(position === undefined ? {} : { position }) }));
    const definite = uncertain ? prior : finding.assessment;
    await client.query(`INSERT INTO runtime_findings(tenant_id,ledger_id,subject_id,rule_id,assessment,evaluator_version,sources,last_definite_assessment,last_definite_evaluator_version)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
      ON CONFLICT(tenant_id,ledger_id,subject_id,rule_id) DO UPDATE SET assessment=EXCLUDED.assessment,evaluator_version=EXCLUDED.evaluator_version,sources=EXCLUDED.sources,last_definite_assessment=EXCLUDED.last_definite_assessment,last_definite_evaluator_version=EXCLUDED.last_definite_evaluator_version,updated_at=clock_timestamp()`, [...identity, finding.assessment, finding.evaluator.version, JSON.stringify(positions), definite, definite === null ? null : finding.evaluator.version]);
    await client.query('COMMIT'); return transition;
  } catch (error) { await client.query('ROLLBACK'); throw error; }
  finally { client.release(); }
}
