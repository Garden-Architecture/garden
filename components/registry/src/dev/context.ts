import { Pool } from 'pg';
import { projectFinding } from '../core/context/finding-projection.js';
import { domainLedgerManifestSchema } from '../core/extensions/manifest.js';
import { DomainLedgerRegistry } from '../core/ledgers/registry.js';
import { HttpPostgresLedgerAdapter } from '../core/ledgers/http-postgres-adapter.js';
import { assembleWorkContext } from '../domains/work/context.js';
import { peopleLedgerManifest } from '../domains/people/manifest.js';
import { decisionLedgerManifest } from '../domains/decision/manifest.js';
import { evaluateStewardship } from '../coherence/stewardship.js';

export async function inspectContext() {
  const base = process.env.GARDEN_DEV_API, token = process.env.GARDEN_DEV_TOKEN, node = process.env.GARDEN_DEV_NODE;
  const peopleAPI = process.env.GARDEN_DEV_PEOPLE_API, decisionAPI = process.env.GARDEN_DEV_DECISION_API, manager = process.env.GARDEN_DEV_MANAGER, approval = process.env.GARDEN_DEV_APPROVAL, rawDSN = process.env.GARDEN_DEV_RUNTIME_DSN;
  if (!base || !token || !node || !peopleAPI || !decisionAPI || !manager || !approval || !rawDSN) throw new Error('Incomplete context configuration');
  const manifest = domainLedgerManifestSchema.parse({ kind: 'domain-ledger', contractVersion: '1', ledgerId: 'target', displayName: 'Development target', version: '1.0.0', schemaVersion: '1.0.0', purpose: 'Synthetic development', ownedResourceTypes: ['node'] });
  const registry = new DomainLedgerRegistry();
  registry.install(new HttpPostgresLedgerAdapter(manifest, base, async () => token));
  registry.install(new HttpPostgresLedgerAdapter(peopleLedgerManifest, peopleAPI, async () => token));
  registry.install(new HttpPostgresLedgerAdapter(decisionLedgerManifest, decisionAPI, async () => token));
  const context = { actorId: 'derived-by-service', tenantId: 'development.test', namespaceId: 'development', correlationId: 'development', capabilities: [] };
  const workingSet = await assembleWorkContext(registry, context, node, manager, approval, process.env.GARDEN_DEV_OBSERVATION || undefined);
  const source = workingSet.sources.find((item) => item.authority.ledger === 'target')!;
  const view = source.value as { position: number; relationships: Array<{ link_id: string; from_node_id: string; to_node_id: string; type: string }> } | undefined;
  const allAvailable = workingSet.sources.every((item) => item.state === 'available');
  const finding = evaluateStewardship({ scope: node, expected: true, source: { authority: source.authority, position: source.position ?? 0, status: !view ? 'unavailable' : allAvailable ? 'complete' : 'incomplete' }, relationships: view?.relationships ?? [] });
  const dsn = new URL(rawDSN), schema = dsn.searchParams.get('search_path');
  if (dsn.hostname !== '127.0.0.1' || dsn.pathname !== '/garden_dev' || dsn.username !== 'garden_dev' || schema !== 'garden_runtime') throw new Error('Refusing non-development Runtime Store');
  dsn.searchParams.delete('search_path'); const pool = new Pool({ connectionString: dsn.toString(), options: `-c search_path=${schema}` });
  try {
    const transition = await projectFinding(pool, finding, workingSet.sources);
    return { assessment: finding.assessment, transition, sources: workingSet.sources.map(({ authority, purpose, state, position }) => ({ authority, purpose, state, position })), consistency: workingSet.consistency };
  } finally { await pool.end(); }
}
