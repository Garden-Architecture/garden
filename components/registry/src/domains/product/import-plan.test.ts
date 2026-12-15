import { describe, expect, it } from 'vitest';
import { compileSnapshot } from './import-plan.js';
import { formatQualifiedReference, parseQualifiedReference } from './qualified-reference.js';

const example = () => ({ productTree: { standardVersion: '0.1', product: { type: 'Product', id: 'p', name: 'P', description: 'What', purpose: 'Why', metadata: { original: 'preserved' }, goals: [{ type: 'Goal', id: 'g', name: 'G', outcome: 'Outcome', jobs: [{ type: 'Job', id: 'j', name: 'J', jobToBeDone: 'When needed, achieve an outcome', workItems: [{ type: 'WorkItem', id: 'w1', name: 'First', description: 'A change', metadata: { status: 'planned', acceptanceEvidence: 'Evidence' } }, { type: 'WorkItem', id: 'w2', name: 'Second', description: 'Another change', relationships: [{ type: 'depends-on', target: 'w1' }] }] }] }] } } });

describe('provisional Product snapshot compilation', () => {
  it('preserves identities, semantics and metadata and generates deterministic first-class links', () => {
    const intents = compileSnapshot(example());
    expect(intents).toEqual(compileSnapshot(example()));
    expect(intents.filter((i) => i.kind === 'CreateNode').map((i) => i.payload.node_id)).toEqual(['p', 'g', 'j', 'w1', 'w2']);
    expect(intents.find((i) => i.payload.node_id === 'w1')).toMatchObject({ payload: { meta: { data: { snapshotMetadata: { status: 'planned', acceptanceEvidence: 'Evidence' } } } } });
    expect(intents.find((i) => i.payload.node_id === 'w2')).toMatchObject({ payload: { meta: { data: { snapshotOrder: 1 } } } });
    expect(intents.filter((i) => i.kind === 'CreateLink')).toHaveLength(5);
    expect(intents.find((i) => i.payload.type === 'depends-on')).toMatchObject({ payload: { from_node_id: 'w2', to_node_id: 'w1' } });
  });
  it('imports portable Materials without inventing media type or size', () => {
    const withMaterial = example(); Object.assign(withMaterial.productTree.product, { materials: [{ title: 'Evidence', url: 'https://example.org/evidence' }] });
    const intent = compileSnapshot(withMaterial).find((item) => item.kind === 'CreateMaterial');
    expect(intent).toMatchObject({ payload: { node_id: 'p', content_ref: 'https://example.org/evidence', meta: { title: 'Evidence' } } });
    expect(intent!.payload).not.toHaveProperty('byte_size');
    expect(intent!.payload).not.toHaveProperty('media_type');
    expect(intent).toEqual(compileSnapshot(withMaterial).find((item) => item.kind === 'CreateMaterial'));
  });
  it('fails closed for unresolved dependencies and unhandled identity envelopes', () => {
    const unsupported = example(); Object.assign(unsupported.productTree.product.metadata, { gardenLedger: {} });
    expect(() => compileSnapshot(unsupported)).toThrow();
    const unknown = example(); unknown.productTree.product.goals[0]!.jobs[0]!.workItems[1]!.relationships![0]!.target = 'missing';
    expect(() => compileSnapshot(unknown)).toThrow('Unresolved');
  });
  it('compiles a qualified external Goal as a Product-owned assertion without fabricating the target', () => {
    const source = example();
    const target = { tenant: 'another garden', ledger: 'organisation', id: 'goal:trust/α' };
    const reference = formatQualifiedReference(target);
    expect(parseQualifiedReference(reference)).toEqual(target);
    Object.assign(source.productTree.product, { organisationGoals: [reference] });
    expect(() => compileSnapshot(source)).toThrow('Product authority');
    const intents = compileSnapshot(source, { productTenant: 'source-garden' });
    expect(intents.find((item) => (item.payload.meta as any)?.resource_type === 'product-contribution')).toMatchObject({ payload: { meta: { data: { type: 'contributes-to', from: { tenant: 'source-garden', ledger: 'product', id: 'p' }, to: target, provenance: { reference } } } } });
    expect(intents.some((item) => item.payload.node_id === target.id)).toBe(false);
    Object.assign(source.productTree.product, { organisationGoals: ['org-goal:unqualified'] });
    expect(() => compileSnapshot(source, { productTenant: 'source-garden' })).toThrow('explicit authority mapping');
  });
});
