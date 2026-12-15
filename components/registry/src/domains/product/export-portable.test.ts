import { expect, it } from 'vitest';
import type { DomainLedgerRegistry } from '../../core/ledgers/registry.js';
import { exportProductTree } from './export-tree.js';
import { compileSnapshot } from './import-plan.js';
import { formatQualifiedReference } from './qualified-reference.js';

const authority = { tenant: 'tenant.test', ledger: 'product' };
const context = { actorId: 'reader', tenantId: 'tenant.test', namespaceId: 'product', correlationId: 'test', capabilities: [] };
function fixture(snapshotMetadata: Record<string, unknown> = {}): DomainLedgerRegistry {
  const nodes: Record<string, { resource_type: string; data: Record<string, unknown> }> = {
    p: { resource_type: 'product', data: { description: 'Product', purpose: 'Purpose' } },
    g: { resource_type: 'goal', data: { outcome: 'Outcome' } },
    j: { resource_type: 'job', data: { jobToBeDone: 'Job' } },
    w: { resource_type: 'work-item', data: { description: 'Work', status: 'in-progress', acceptanceCriteria: ['Verify outcome'], snapshotMetadata } },
  };
  const child: Record<string, string> = { p: 'g', g: 'j', j: 'w' };
  return { route: async (_ledger: string, _operation: string, input: unknown) => {
    const q = input as Record<string, string>;
    if (q.records) return {ok:true,value:{version:'1',tenant:'tenant.test',ledger:'product',position:5,nodes:[{node_id:'contribution:original',title:'Contribution',meta:{ledger_id:'product',resource_type:'product-contribution',schema_version:'1.0.0',data:{type:'contributes-to',from:{tenant:'tenant.test',ledger:'product',id:'p'},to:{tenant:'other',ledger:'organisation',id:'goal:trust'},provenance:{source:'historical'}}}}]}};
    if (q.id) { const n = nodes[q.id]!; return { ok: true, value: { authority, position: 5, node: { node_id: q.id, title: q.id, meta: { ledger_id: 'product', schema_version:'1.0.0', ...n } } } }; }
    if (q.from) return { ok: true, value: { authority, position: 5, relationships: child[q.from] ? [{ link_id: `link:${q.from}`, from_node_id: q.from, to_node_id: child[q.from], type: 'contains' }] : [] } };
    return { ok: true, value: { authority, position: 5, materials: [] } };
  } } as unknown as DomainLedgerRegistry;
}

it('exports native Work Item status and acceptance as portable metadata', async () => {
  const result = await exportProductTree(fixture(), context, 'p');
  expect(result.snapshot.productTree.product.goals![0]!.jobs![0]!.workItems![0]!.metadata).toMatchObject({ status: 'in-progress', acceptanceCriteria: ['Verify outcome'] });
});

it('exports and recompiles a qualified Product contribution without losing its identity or target', async () => {
  const exported=await exportProductTree(fixture(),context,'p',undefined,{authority:'grant:observe',purpose:'organisation-navigation'});
  const ref=formatQualifiedReference({tenant:'other',ledger:'organisation',id:'goal:trust'});
  expect(exported.snapshot.productTree.product.organisationGoals).toEqual([ref]);
  const intent=compileSnapshot(exported.snapshot,{productTenant:'tenant.test'}).find((item)=>item.payload.node_id==='contribution:original');
  expect(intent).toMatchObject({payload:{meta:{data:{type:'contributes-to',to:{tenant:'other',ledger:'organisation',id:'goal:trust'},provenance:{source:'historical'}}}}});
});

it('refuses to silently export conflicting status claims', async () => {
  await expect(exportProductTree(fixture({ status: 'complete' }), context, 'p')).rejects.toThrow('Conflicting portable status');
});
