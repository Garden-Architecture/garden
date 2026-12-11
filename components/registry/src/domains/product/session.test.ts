import { describe, expect, it } from 'vitest';
import { productTreeSnapshotSchema } from './snapshot.js';
import { sessionContext } from './session.js';

const snapshot = productTreeSnapshotSchema.parse({ productTree: { standardVersion: '0.1', productId: 'p', product: { id: 'p', type: 'Product', name: 'Product', description: 'Description', purpose: 'Purpose', goals: [{ id: 'g', type: 'Goal', name: 'Goal', outcome: 'Outcome', jobs: [{ id: 'j', type: 'Job', name: 'Job', jobToBeDone: 'Work', workItems: [{ id: 'w', type: 'WorkItem', name: 'Work', description: 'Description', relationships: [{ type: 'depends-on', target: 'dep' }] }, { id: 'dep', type: 'WorkItem', name: 'Dependency', description: 'Dependency description' }] }] }] } } });
const tree = { position: 17, snapshot, versionReferences: [], recordedSelections: [] };
describe('authenticated session context projection', () => {
  it('returns the work, its Product ancestry, dependencies and recorded basis', () => {
    expect(sessionContext(tree, 'w')).toMatchObject({ position: 17, product: { id: 'p', purpose: 'Purpose' }, goal: { id: 'g' }, job: { id: 'j' }, workItem: { id: 'w' }, dependencies: [{ id: 'dep' }] });
  });
  it('rejects unavailable work and missing dependency context', () => {
    expect(() => sessionContext(tree, 'missing')).toThrow('Work Item unavailable');
    const copy = structuredClone(tree); copy.snapshot.productTree.product.goals![0]!.jobs![0]!.workItems!.pop();
    expect(() => sessionContext(copy, 'w')).toThrow('Dependency context unavailable');
  });
  it('returns the full tree at its recorded position when no work is selected', () => {
    expect(sessionContext(tree)).toMatchObject({ position: 17, product: { id: 'p', goals: [{ id: 'g' }] } });
  });
});
