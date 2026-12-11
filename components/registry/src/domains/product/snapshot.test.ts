import { describe, expect, it } from 'vitest';
import { productResourceSchemas } from './manifest.js';
import { productTreeSnapshotSchema } from './snapshot.js';

const snapshot = () => ({ productTree: { standardVersion: '0.1', productId: 'product:p', product: { type: 'Product', id: 'product:p', name: 'P', description: 'What it is', purpose: 'Why it exists', goals: [{ type: 'Goal', id: 'goal:g', name: 'G', outcome: 'A changed state', jobs: [{ type: 'Job', id: 'job:j', name: 'J', jobToBeDone: 'When needed, accomplish an outcome', workItems: [{ type: 'WorkItem', id: 'work:w', name: 'W', description: 'Make a bounded change', materials: [{ title: 'Evidence', url: 'https://example.org/evidence' }] }] }] }] } } });

describe('portable Product Tree semantics', () => {
  it('accepts the published minimum without donor-only priority or status', () => {
    expect(productTreeSnapshotSchema.safeParse(snapshot()).success).toBe(true);
    expect(productResourceSchemas.product.safeParse({ description: 'What', purpose: 'Why' }).success).toBe(true);
    expect(productResourceSchemas.job.safeParse({ jobToBeDone: '' }).success).toBe(false);
    expect(productResourceSchemas['work-item'].safeParse({ description: 'Do work', snapshotMetadata: { status: 'planned' }, snapshotOrder: 0 }).success).toBe(true);
    expect(productResourceSchemas['work-item'].safeParse({ description: 'Do work', status: 7 }).success).toBe(false);
  });
  it('rejects duplicate identities, missing meaning and an extra hierarchy level', () => {
    const duplicate = snapshot(); duplicate.productTree.product.goals[0]!.jobs[0]!.workItems[0]!.id = 'goal:g';
    expect(productTreeSnapshotSchema.safeParse(duplicate).success).toBe(false);
    const missing = snapshot(); missing.productTree.product.purpose = '';
    expect(productTreeSnapshotSchema.safeParse(missing).success).toBe(false);
    const extra = snapshot(); Object.assign(extra.productTree.product.goals[0]!.jobs[0]!.workItems[0]!, { subTasks: [] });
    expect(productTreeSnapshotSchema.safeParse(extra).success).toBe(false);
  });
  it('rejects malformed Materials, root mismatch and internal Organisation Goal references', () => {
    const badMaterial = snapshot(); badMaterial.productTree.product.goals[0]!.jobs[0]!.workItems[0]!.materials[0]!.url = '';
    expect(productTreeSnapshotSchema.safeParse(badMaterial).success).toBe(false);
    const wrongRoot = snapshot(); wrongRoot.productTree.productId = 'product:other';
    expect(productTreeSnapshotSchema.safeParse(wrongRoot).success).toBe(false);
    const internal = snapshot(); Object.assign(internal.productTree.product, { organisationGoals: ['goal:g'] });
    expect(productTreeSnapshotSchema.safeParse(internal).success).toBe(false);
  });
});
