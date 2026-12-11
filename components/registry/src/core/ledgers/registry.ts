import { domainLedgerManifestSchema } from '../extensions/manifest.js';
import type {
  DomainLedgerAdapter,
  LedgerOperationContext,
  LedgerResult,
} from './contract.js';

export interface RegisteredLedgerSnapshot {
  ledgerId: string;
  displayName: string;
  version: string;
  schemaVersion: string;
  contractVersion: '1';
  capabilities: string[];
  policyRequirements: string[];
  projectionIds: string[];
  syncProfile?: string;
  enabled: boolean;
  health: 'unknown' | 'healthy' | 'unhealthy';
}

interface RegisteredLedger {
  adapter: DomainLedgerAdapter;
  enabled: boolean;
  health: 'unknown' | 'healthy' | 'unhealthy';
}

export class DomainLedgerRegistry {
  private readonly entries = new Map<string, RegisteredLedger>();

  install(adapter: DomainLedgerAdapter): void {
    const manifest = domainLedgerManifestSchema.parse(adapter.manifest);
    if (adapter.contractVersion !== manifest.contractVersion) {
      throw new Error(`Ledger contract mismatch: ${manifest.ledgerId}`);
    }
    if (this.entries.has(manifest.ledgerId)) throw new Error(`Duplicate ledger: ${manifest.ledgerId}`);
    this.entries.set(manifest.ledgerId, { adapter, enabled: true, health: 'unknown' });
  }

  upgrade(adapter: DomainLedgerAdapter): void {
    const manifest = domainLedgerManifestSchema.parse(adapter.manifest);
    const current = this.entries.get(manifest.ledgerId);
    if (!current) throw new Error(`Unknown ledger: ${manifest.ledgerId}`);
    if (adapter.contractVersion !== current.adapter.contractVersion) {
      throw new Error(`Incompatible ledger contract upgrade: ${manifest.ledgerId}`);
    }
    if (compareSemver(manifest.version, current.adapter.manifest.version) < 0) {
      throw new Error(`Ledger downgrade is not supported: ${manifest.ledgerId}`);
    }
    this.entries.set(manifest.ledgerId, {
      adapter,
      enabled: current.enabled,
      health: 'unknown',
    });
  }

  setEnabled(ledgerId: string, enabled: boolean): void {
    const entry = this.entries.get(ledgerId);
    if (!entry) throw new Error(`Unknown ledger: ${ledgerId}`);
    entry.enabled = enabled;
  }

  async refreshHealth(ledgerId?: string): Promise<void> {
    const targets = ledgerId
      ? [[ledgerId, this.entries.get(ledgerId)] as const]
      : [...this.entries.entries()];
    for (const [id, entry] of targets) {
      if (!entry) throw new Error(`Unknown ledger: ${id}`);
      try {
        entry.health = (await entry.adapter.health()).ok ? 'healthy' : 'unhealthy';
      } catch {
        entry.health = 'unhealthy';
      }
    }
  }

  list(): RegisteredLedgerSnapshot[] {
    return [...this.entries.values()]
      .map(({ adapter, enabled, health }) => ({
        ledgerId: adapter.manifest.ledgerId,
        displayName: adapter.manifest.displayName,
        version: adapter.manifest.version,
        schemaVersion: adapter.manifest.schemaVersion,
        contractVersion: adapter.contractVersion,
        capabilities: [...adapter.manifest.capabilities],
        policyRequirements: [...adapter.manifest.policyRequirements],
        projectionIds: [...adapter.manifest.projectionIds],
        syncProfile: adapter.manifest.syncProfile,
        enabled,
        health,
      }))
      .sort((a, b) => a.ledgerId.localeCompare(b.ledgerId));
  }

  async route(
    ledgerId: string,
    operation: 'plan' | 'apply' | 'read' | 'history' | 'sync',
    input: unknown,
    context: LedgerOperationContext,
  ): Promise<LedgerResult<unknown>> {
    const entry = this.entries.get(ledgerId);
    if (!entry) return failure('unknown-ledger', `Unknown ledger: ${ledgerId}`, ledgerId, false);
    if (!entry.enabled) return failure('ledger-disabled', `Ledger is disabled: ${ledgerId}`, ledgerId, false);
    if (entry.health === 'unhealthy') {
      return failure('ledger-unhealthy', `Ledger is unhealthy: ${ledgerId}`, ledgerId, true);
    }
    if (operation === 'sync') {
      return entry.adapter.sync
        ? entry.adapter.sync(context)
        : failure('invalid-request', `Ledger does not support sync: ${ledgerId}`, ledgerId, false);
    }
    return entry.adapter[operation](input, context);
  }
}

function failure(
  code: 'unknown-ledger' | 'ledger-disabled' | 'ledger-unhealthy' | 'invalid-request',
  message: string,
  ledgerId: string,
  retryable: boolean,
): LedgerResult<never> {
  return { ok: false, error: { code, message, ledgerId, retryable } };
}

function compareSemver(a: string, b: string): number {
  const aa = a.split(/[.-]/).slice(0, 3).map(Number);
  const bb = b.split(/[.-]/).slice(0, 3).map(Number);
  for (let i = 0; i < 3; i += 1) {
    const difference = (aa[i] ?? 0) - (bb[i] ?? 0);
    if (difference !== 0) return difference;
  }
  return 0;
}
