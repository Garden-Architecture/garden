import { describe, expect, it } from 'vitest';
import { DomainLedgerRegistry } from '../../core/ledgers/registry.js';
import { HttpPostgresLedgerAdapter } from '../../core/ledgers/http-postgres-adapter.js';
import { productLedgerManifest } from './manifest.js';
import { exportProductTree } from './export-tree.js';
import { compileSnapshot } from './import-plan.js';

describe.skipIf(!process.env.GA_VERSION_API)('Product versions and historical snapshot', () => {
  it('reports versions separately from a portable tree and reconstructs the Tree Version basis', async () => {
    const registry = new DomainLedgerRegistry();
    registry.install(new HttpPostgresLedgerAdapter(productLedgerManifest, process.env.GA_VERSION_API!, async () => process.env.GA_VERSION_TOKEN!));
    const context = { actorId: '', tenantId: 'tenant.test', namespaceId: 'product', correlationId: 'test', capabilities: [] };
    const current = await exportProductTree(registry, context, 'product:p');
    const tree = current.versionReferences.find((v) => v.id === 'version:tree-1');
    expect(current.versionReferences.map((v) => v.id).sort()).toEqual(['version:product-1', 'version:product-2', 'version:tree-1']);
    expect(current.recordedSelections.find((v) => v.type === 'selected-product-version')?.target).toBe('version:product-2');
    const previouslySelected = await exportProductTree(registry, context, 'product:p', Number(process.env.GA_SELECTION_FIRST));
    expect(previouslySelected.recordedSelections.find((v) => v.type === 'selected-product-version')?.target).toBe('version:product-1');
    expect(tree).toMatchObject({ type: 'product-tree-version', relationshipId: 'link:tree-version-1' });
    const prior = await exportProductTree(registry, context, 'product:p', Number(tree!.data.basisPosition));
    expect(prior.versionReferences).toEqual([]);
    expect(prior.snapshot.productTree.product.id).toBe(current.snapshot.productTree.product.id);
    expect(compileSnapshot(current.snapshot).length).toBeGreaterThan(0);
  });
});
