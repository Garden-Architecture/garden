import { z } from 'zod';
import { domainLedgerManifestSchema } from '../../core/extensions/manifest.js';

// Adapted from Futurematic Core's Product manifest. Fields required by the
// published Product Tree Standard remain mandatory; donor-specific priority,
// rationale and status are optional rather than additional conformance rules.
const text = z.string().refine((value) => value.trim().length > 0, 'Non-empty text required');
const common = { provenance: z.record(z.string(), z.unknown()).optional(), snapshotMetadata: z.record(z.string(), z.unknown()).optional(), snapshotOrder: z.number().int().nonnegative().safe().optional() };
export const productResourceSchemas = {
  product: z.object({ description: text, purpose: text, ...common, importSource: z.object({ standardVersion: z.literal('0.1'), snapshotAt: z.string().datetime({ offset: true }).optional() }).strict().optional() }).strict(),
  goal: z.object({ outcome: text, description: text.optional(), ...common }).strict(),
  job: z.object({ jobToBeDone: z.union([text, z.object({ actor: text.optional(), situation: text, motivation: text, expectedOutcome: text }).strict()]), ...common }).strict(),
  'work-item': z.object({ description: text, acceptanceCriteria: z.array(text).optional(), status: text.optional(), ...common }).strict(),
};

export const productLedgerManifest = domainLedgerManifestSchema.parse({
  kind: 'domain-ledger', contractVersion: '1', ledgerId: 'product', displayName: 'Product Ledger', version: '1.0.0', schemaVersion: '1.0.0',
  purpose: 'Product intent and Product Tree context.',
  ownedResourceTypes: Object.keys(productResourceSchemas), eventTypes: ['product.resource.created', 'product.resource.amended', 'product.resource.retired'],
  resourceSchemas: Object.fromEntries(Object.keys(productResourceSchemas).map((key) => [key, `garden.product.${key}.v1`])),
  capabilities: ['read', 'history', 'plan', 'apply'], reads: ['resource', 'tree', 'history'], intents: ['create', 'amend', 'retire'],
  invariants: ['Product→Goal→Job→Work Item hierarchy', 'history is immutable'], policyRequirements: ['product.write'], policyHooks: ['before-plan', 'before-apply'],
  referenceTypes: ['contains', 'depends-on', 'supersedes'], projectionIds: ['product.tree.v1'], migrations: [], healthChecks: ['kernel-authority'],
});
