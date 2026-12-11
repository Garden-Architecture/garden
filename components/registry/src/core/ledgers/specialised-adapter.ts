import { z } from 'zod';
import type { DomainLedgerManifest } from '../extensions/manifest.js';
import { parseResourceAddress } from '../identity/resource-address.js';
import type { DomainLedgerAdapter, LedgerOperationContext, LedgerResult } from './contract.js';
import { HttpPostgresLedgerAdapter } from './http-postgres-adapter.js';

// Adapt the donor's schema-validated domain mutation shape to the v1 Kernel API.
// Actual change authorization still belongs to the backend effect boundary.
export class SpecialisedLedgerAdapter implements DomainLedgerAdapter {
  readonly contractVersion = '1' as const;
  constructor(readonly manifest: DomainLedgerManifest, private readonly schemas: Record<string, z.ZodType>, private readonly backend: HttpPostgresLedgerAdapter) {
    if (manifest.ledgerId !== backend.manifest.ledgerId) throw new Error('Ledger mismatch');
  }
  async plan(input: unknown, context: LedgerOperationContext): Promise<LedgerResult<unknown>> {
    try {
      const mutation = z.object({ operation: z.enum(['create', 'amend', 'retire']), address: z.string(), resourceType: z.string(), title: z.string().min(1).optional(), data: z.record(z.string(), z.unknown()).optional() }).strict().parse(input);
      const address = parseResourceAddress(mutation.address);
      if (address.tenant !== context.tenantId || address.ledger !== this.manifest.ledgerId || address.resourceType !== mutation.resourceType || address.version || address.at) throw new Error('Resource address outside Ledger scope');
      const validator = this.schemas[mutation.resourceType];
      if (!validator || !this.manifest.ownedResourceTypes.includes(mutation.resourceType)) throw new Error('Unsupported resource type');
      let payload: Record<string, unknown> = { node_id: mutation.address };
      if (mutation.operation !== 'retire') {
        if (!mutation.title) throw new Error('Title required');
        const data = validator.parse(mutation.data);
        payload = { ...payload, title: mutation.title, meta: { ledger_id: this.manifest.ledgerId, resource_type: mutation.resourceType, schema_version: this.manifest.schemaVersion, data } };
      }
      const kind = mutation.operation === 'create' ? 'CreateNode' : mutation.operation === 'amend' ? 'AmendNode' : 'RetireNode';
      return this.backend.plan({ intents: [{ kind, payload }] }, context);
    } catch { return { ok: false, error: { code: 'invalid-request', message: 'Invalid domain mutation', ledgerId: this.manifest.ledgerId, retryable: false } }; }
  }
  apply(input: unknown, context: LedgerOperationContext): Promise<LedgerResult<unknown>> { return this.backend.apply(input, context); }
  read(input: unknown, context: LedgerOperationContext): Promise<LedgerResult<unknown>> { return this.backend.read(input, context); }
  history(input: unknown, context: LedgerOperationContext): Promise<LedgerResult<unknown>> { return this.backend.history(input, context); }
  health(): Promise<{ ok: boolean }> { return this.backend.health(); }
}
