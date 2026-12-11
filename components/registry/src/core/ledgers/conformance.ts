import { domainLedgerManifestSchema } from '../extensions/manifest.js';
import type { DomainLedgerAdapter, LedgerOperationContext } from './contract.js';

export interface LedgerConformanceResult {
  passed: boolean;
  checks: Array<{ name: string; passed: boolean; detail?: string }>;
}

const fixtureContext: LedgerOperationContext = {
  actorId: 'conformance:test',
  tenantId: 'tenant-a',
  namespaceId: 'namespace-a',
  correlationId: 'correlation-a',
  capabilities: ['conformance'],
};

export async function runLedgerConformance(
  adapter: DomainLedgerAdapter,
): Promise<LedgerConformanceResult> {
  const checks: LedgerConformanceResult['checks'] = [];
  try {
    domainLedgerManifestSchema.parse(adapter.manifest);
    checks.push({ name: 'manifest', passed: true });
  } catch (error) {
    checks.push({ name: 'manifest', passed: false, detail: String(error) });
  }
  checks.push({
    name: 'contract-version',
    passed: adapter.contractVersion === adapter.manifest.contractVersion,
  });
  try {
    const health = await adapter.health();
    checks.push({ name: 'health-shape', passed: typeof health.ok === 'boolean' });
  } catch (error) {
    checks.push({ name: 'health-shape', passed: false, detail: String(error) });
  }
  for (const operation of ['plan', 'read', 'history'] as const) {
    try {
      const result = await adapter[operation]({ conformance: true }, fixtureContext);
      checks.push({
        name: `${operation}-structured-result`,
        passed: typeof result === 'object' && result !== null && typeof result.ok === 'boolean',
      });
    } catch (error) {
      checks.push({ name: `${operation}-structured-result`, passed: false, detail: String(error) });
    }
  }
  return { passed: checks.every((check) => check.passed), checks };
}
