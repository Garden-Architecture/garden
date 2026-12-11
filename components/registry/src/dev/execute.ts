import { Pool } from 'pg';
import { domainLedgerManifestSchema } from '../core/extensions/manifest.js';
import { DomainLedgerRegistry } from '../core/ledgers/registry.js';
import { HttpPostgresLedgerAdapter } from '../core/ledgers/http-postgres-adapter.js';
import { coordinateApprovedPlan } from '../core/runtime-store/approved-plan.js';
import { PostgresStaging } from '../core/runtime-store/postgres-staging.js';
import { inspectContext } from './context.js';

async function main() {
  const base = process.env.GARDEN_DEV_API, credential = process.env.GARDEN_DEV_TOKEN, rawDSN = process.env.GARDEN_DEV_RUNTIME_DSN;
  const plan = process.env.GARDEN_DEV_PLAN, hash = process.env.GARDEN_DEV_PLAN_HASH, approval = process.env.GARDEN_DEV_APPROVAL, nodeID = process.env.GARDEN_DEV_NODE;
  const peopleAPI = process.env.GARDEN_DEV_PEOPLE_API, decisionAPI = process.env.GARDEN_DEV_DECISION_API, manager = process.env.GARDEN_DEV_MANAGER;
  if (!base || !credential || !rawDSN || !plan || !hash || !approval || !nodeID || !peopleAPI || !decisionAPI || !manager) throw new Error('Incomplete development interaction configuration');
  const dsn = new URL(rawDSN), schema = dsn.searchParams.get('search_path');
  if (dsn.hostname !== '127.0.0.1' || dsn.pathname !== '/garden_dev' || dsn.username !== 'garden_dev' || schema !== 'garden_runtime') throw new Error('Refusing non-development Runtime Store');
  dsn.searchParams.delete('search_path');
  const pool = new Pool({ connectionString: dsn.toString(), options: `-c search_path=${schema}` });
  const manifest = domainLedgerManifestSchema.parse({ kind: 'domain-ledger', contractVersion: '1', ledgerId: 'target', displayName: 'Development target', version: '1.0.0', schemaVersion: '1.0.0', purpose: 'Synthetic development', ownedResourceTypes: ['node'] });
  const registry = new DomainLedgerRegistry(); registry.install(new HttpPostgresLedgerAdapter(manifest, base, async () => credential));
  const context = { actorId: 'derived-by-service', tenantId: 'development.test', namespaceId: 'development', correlationId: 'development', capabilities: [] };
  try {
    const staging = new PostgresStaging(pool); await staging.install();
    const result = await coordinateApprovedPlan(staging, registry, { ledgerId: 'target', planId: plan, planHash: hash, approvalId: approval, context });
    if (result.state !== 'confirmed') throw new Error('Effect outcome unresolved; staging remains unknown');
    const contextResult = await inspectContext();
    process.stdout.write(JSON.stringify({ plan, operation: result.operationId, runtime: result.stagingId, ...contextResult }) + '\n');
  } finally { await pool.end(); }
}
main().catch((error: unknown) => { process.stderr.write(`Development interaction failed: ${error instanceof Error ? error.message : 'unknown error'}\n`); process.exitCode = 1; });
