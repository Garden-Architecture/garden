import { describe, expect, it } from 'vitest';
import { domainLedgerManifestSchema } from '../extensions/manifest.js';
import type { DomainLedgerAdapter, LedgerOperationContext, LedgerResult } from './contract.js';
import { runLedgerConformance } from './conformance.js';
import { DomainLedgerRegistry } from './registry.js';

const context: LedgerOperationContext = {
  actorId: 'user:test',
  tenantId: 'tenant-test',
  namespaceId: 'namespace-test',
  correlationId: 'corr-test',
  capabilities: ['read'],
};

function adapter(version = '1.0.0', healthy = true): DomainLedgerAdapter {
  const manifest = domainLedgerManifestSchema.parse({
    kind: 'domain-ledger',
    contractVersion: '1',
    ledgerId: 'test.product',
    displayName: 'Test Product',
    version,
    schemaVersion: '1.0.0',
    purpose: 'Conformance fixture',
    ownedResourceTypes: ['product.goal'],
    eventTypes: ['product.goal.created'],
    capabilities: ['read', 'plan', 'apply'],
  });
  const result = async (input: unknown): Promise<LedgerResult<unknown>> => ({ ok: true, value: input });
  return {
    contractVersion: '1',
    manifest,
    plan: result,
    apply: result,
    read: result,
    history: result,
    health: async () => ({ ok: healthy }),
  };
}

describe('DomainLedgerRegistry', () => {
  it('installs, disables, upgrades, and routes without exposing adapter credentials', async () => {
    const registry = new DomainLedgerRegistry();
    registry.install(adapter());
    expect(await registry.route('missing', 'read', {}, context)).toMatchObject({
      ok: false,
      error: { code: 'unknown-ledger' },
    });
    expect(await registry.route('test.product', 'read', { id: 'g1' }, context)).toEqual({
      ok: true,
      value: { id: 'g1' },
    });
    registry.setEnabled('test.product', false);
    expect(await registry.route('test.product', 'read', {}, context)).toMatchObject({
      ok: false,
      error: { code: 'ledger-disabled' },
    });
    registry.upgrade(adapter('1.1.0'));
    expect(registry.list()[0]).toMatchObject({ version: '1.1.0', enabled: false });
    expect(registry.list()[0]).not.toHaveProperty('adapter');
  });

  it('isolates unhealthy ledgers and supplies a reusable conformance harness', async () => {
    const registry = new DomainLedgerRegistry();
    const fixture = adapter('1.0.0', false);
    registry.install(fixture);
    await registry.refreshHealth();
    expect(await registry.route('test.product', 'read', {}, context)).toMatchObject({
      ok: false,
      error: { code: 'ledger-unhealthy', retryable: true },
    });
    expect((await runLedgerConformance(adapter())).passed).toBe(true);
  });

  it('rejects duplicates and downgrades', () => {
    const registry = new DomainLedgerRegistry();
    registry.install(adapter('2.0.0'));
    expect(() => registry.install(adapter('2.0.0'))).toThrow(/Duplicate ledger/);
    expect(() => registry.upgrade(adapter('1.9.0'))).toThrow(/downgrade/);
  });
});
