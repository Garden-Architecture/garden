import { describe, expect, it } from 'vitest';
import { DomainLedgerRegistry } from '../../core/ledgers/registry.js';
import { HttpPostgresLedgerAdapter } from '../../core/ledgers/http-postgres-adapter.js';
import { productLedgerManifest } from './manifest.js';
import { exportProductTree } from './export-tree.js';
import { compareProductSnapshots } from './compare-snapshots.js';

describe.skipIf(!process.env.GA_ROUNDTRIP_SOURCE)('synthetic Product exchange between isolated Ledgers', () => {
  it('preserves tree semantics and relationship and Material identities', async () => {
    const registry = (base: string) => { const r = new DomainLedgerRegistry(); r.install(new HttpPostgresLedgerAdapter(productLedgerManifest, base, async () => process.env.GA_ROUNDTRIP_TOKEN!)); return r; };
    const ctx = { actorId: 'fixture', tenantId: 'tenant.test', namespaceId: 'synthetic', correlationId: 'fixture', capabilities: [] };
    const before = await exportProductTree(registry(process.env.GA_ROUNDTRIP_SOURCE!), ctx, 'product:import-fixture', Number(process.env.GA_ROUNDTRIP_AT));
    const after = await exportProductTree(registry(process.env.GA_ROUNDTRIP_DEST!), ctx, 'product:import-fixture');
    expect(compareProductSnapshots(before.snapshot, after.snapshot).equivalent).toBe(true);
    const normalise = (value: unknown): unknown => {
      if (Array.isArray(value)) return value.map(normalise);
      if (value === null || typeof value !== 'object') return value;
      const object = value as Record<string, unknown>;
      return Object.fromEntries(Object.entries(object).filter(([key]) => key !== 'nodeMetadata').map(([key, child]) => [key, normalise(child)]));
    };
    expect(normalise(after.snapshot)).toEqual(normalise(before.snapshot));
    expect(after.position).not.toBe(before.position);
  });
});
