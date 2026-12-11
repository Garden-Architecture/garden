import { describe, expect, it } from 'vitest';
import { writeFile } from 'node:fs/promises';
import { DomainLedgerRegistry } from '../../core/ledgers/registry.js';
import { HttpPostgresLedgerAdapter } from '../../core/ledgers/http-postgres-adapter.js';
import { productLedgerManifest } from './manifest.js';
import { exportProductTree } from './export-tree.js';
import { compileSnapshot } from './import-plan.js';
import { ParticipantRuntime } from './participant-runtime.js';

const enabled = !!process.env.GA_PRODUCT_API;
describe.skipIf(!enabled)('Product Tree historical export against PostgreSQL', () => {
  it('reconstructs before and after states and retains relationship and Material identity', async () => {
    const makeRegistry = (token: string) => {
      const registry = new DomainLedgerRegistry();
      registry.install(new HttpPostgresLedgerAdapter(productLedgerManifest, process.env.GA_PRODUCT_API!, async () => token));
      return registry;
    };
    const context = { actorId: 'untrusted-caller', tenantId: 'tenant.test', namespaceId: 'product', correlationId: 'fixture', capabilities: [] };
    const registry = makeRegistry(process.env.GA_PRODUCT_TOKEN!);
    const first = await exportProductTree(registry, context, 'product:p', Number(process.env.GA_PRODUCT_FIRST));
    const latest = await exportProductTree(registry, context, 'product:p');
    if (process.env.GA_RUNTIME_STATE_DIR) {
      const runtime = new ParticipantRuntime(registry, context, 'product:p', undefined, process.env.GA_RUNTIME_STATE_DIR);
      const previous = await runtime.cached();
      if (process.env.GA_RUNTIME_EXPECT_CACHE === '1') expect(previous).toMatchObject({ source: { state: 'stale', position: latest.position } });
      else expect(previous).toBeUndefined();
      expect(await runtime.refresh()).toMatchObject({ source: { state: 'fresh', position: latest.position } });
      if (process.env.GA_RUNTIME_STATE_DIR_2 && process.env.GA_PRODUCT_SECOND_TOKEN) {
        if (!process.env.GA_RUNTIME_STATE_DIR_2) throw new Error('Second participant state directory required');
        const second = new ParticipantRuntime(makeRegistry(process.env.GA_PRODUCT_SECOND_TOKEN), { ...context, actorId: 'software:second' }, 'product:p', undefined, process.env.GA_RUNTIME_STATE_DIR_2);
        const secondPrevious = await second.cached();
        if (process.env.GA_RUNTIME_EXPECT_CACHE === '1') expect(secondPrevious).toMatchObject({ source: { state: 'stale', position: latest.position } });
        else expect(secondPrevious).toBeUndefined();
        expect(await second.refresh()).toMatchObject({ source: { state: 'fresh', position: latest.position } });
      }
      const denied = new ParticipantRuntime(makeRegistry(process.env.GA_PRODUCT_DENIED!), context, 'product:p', undefined, process.env.GA_RUNTIME_STATE_DIR);
      expect(await denied.refresh()).toMatchObject({ source: { state: 'restricted' }, context: null });
      expect(await runtime.cached()).toMatchObject({ source: { state: 'restricted' }, context: null });
      expect(await runtime.refresh()).toMatchObject({ source: { state: 'fresh', position: latest.position } });
    }
    const oldWork = first.snapshot.productTree.product.goals![0]!.jobs![0]!.workItems![0]!;
    const newWork = latest.snapshot.productTree.product.goals![0]!.jobs![0]!.workItems![0]!;
    expect(oldWork).toMatchObject({ id: 'work:w', name: 'Original' });
    expect(oldWork.materials ?? []).toEqual([]);
    expect(newWork).toMatchObject({ id: 'work:w', name: 'Amended', materials: [{ title: 'Evidence', url: 'https://example.invalid/proof' }], metadata: { gardenLedger: { nodeMetadata: { resource_type: 'work-item', data: { description: 'Bounded change' } }, materials: [{ id: 'evidence:w' }] } } });
    expect(latest.snapshot.productTree.product.goals![0]!.jobs![0]!.metadata).toMatchObject({ gardenLedger: { relationships: [{ id: 'link:jw', type: 'contains', target: 'work:w' }] } });
    expect(latest.position).toBe(Number(process.env.GA_PRODUCT_LAST));
    expect(latest.snapshot.productTree).not.toHaveProperty('snapshotAt');
    const importedBefore = await exportProductTree(registry, context, 'product:import-fixture', Number(process.env.GA_IMPORTED_AT));
    const importedAfter = await exportProductTree(registry, context, 'product:import-fixture');
    const beforeItems = importedBefore.snapshot.productTree.product.goals![0]!.jobs![0]!.workItems!;
    const afterItems = importedAfter.snapshot.productTree.product.goals![0]!.jobs![0]!.workItems!;
    expect(beforeItems.map((item) => item.id)).toEqual(['work:import-fixture']);
    expect(beforeItems[0]!.materials).toEqual([{ title: 'Imported evidence', url: 'https://example.invalid/imported' }]);
    expect(afterItems.find((item) => item.id === 'work:discovered')).toMatchObject({ metadata: { status: 'complete' }, materials: [{ title: 'Verification', url: 'https://example.invalid/test' }] });
    const roundTrip = compileSnapshot(importedAfter.snapshot);
    expect(roundTrip.find((intent) => intent.payload.link_id === 'link:discovered')).toMatchObject({ payload: { from_node_id: 'job:import-fixture', to_node_id: 'work:discovered' } });
    expect(roundTrip.find((intent) => intent.payload.material_id === 'evidence:discovered')).toMatchObject({ payload: { byte_size: 0, media_type: 'text/plain' } });
    const importedEvidence = roundTrip.find((intent) => intent.kind === 'CreateMaterial' && intent.payload.node_id === 'work:import-fixture');
    expect(importedEvidence).toBeDefined();
    expect(importedEvidence!.payload).not.toHaveProperty('byte_size');
    expect(importedEvidence!.payload).not.toHaveProperty('media_type');
    if (process.env.GA_ROUNDTRIP_INTENTS_PATH) await writeFile(process.env.GA_ROUNDTRIP_INTENTS_PATH, JSON.stringify(roundTrip));

    await expect(exportProductTree(makeRegistry(process.env.GA_PRODUCT_DENIED!), context, 'product:p')).rejects.toThrow('unavailable or restricted');
    await expect(exportProductTree(registry, context, 'product:p', latest.position + 100)).rejects.toThrow('unavailable or restricted');
  });
});
