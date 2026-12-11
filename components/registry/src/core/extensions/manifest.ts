import { z } from 'zod';

const extensionIdSchema = z.string().regex(/^[a-z][a-z0-9.-]*$/);
const versionSchema = z.string().regex(/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/);

export const extensionReferenceSchema = z.object({
  id: extensionIdSchema,
  version: versionSchema,
  required: z.boolean().default(true),
  capabilities: z.array(z.string().min(1)).default([]),
});

export type ExtensionReference = z.infer<typeof extensionReferenceSchema>;
export type ExtensionReferenceInput = z.input<typeof extensionReferenceSchema>;

export const productExtensionManifestSchema = z.object({
  kind: z.literal('product'),
  contractVersion: z.literal('1'),
  productId: extensionIdSchema,
  displayName: z.string().min(1),
  version: versionSchema,
  configurationNamespace: z.string().min(1),
  domainLedgers: z.array(extensionReferenceSchema).default([]),
  tools: z.array(extensionReferenceSchema).default([]),
  policies: z.array(extensionReferenceSchema).default([]),
  contextProviders: z.array(extensionReferenceSchema).default([]),
  uiSurfaces: z.array(extensionReferenceSchema).default([]),
  externalConnections: z.array(extensionReferenceSchema).default([]),
  planningStrategies: z.array(extensionReferenceSchema).default([]),
  implementationEnvironments: z.array(extensionReferenceSchema).default([]),
  deploymentProfiles: z.array(extensionReferenceSchema).default([]),
});

export type ProductExtensionManifest = z.infer<typeof productExtensionManifestSchema>;
export type ProductExtensionManifestInput = z.input<typeof productExtensionManifestSchema>;

export const domainLedgerManifestSchema = z.object({
  kind: z.literal('domain-ledger'),
  contractVersion: z.literal('1'),
  ledgerId: extensionIdSchema,
  displayName: z.string().min(1),
  version: versionSchema,
  schemaVersion: versionSchema,
  purpose: z.string().min(1),
  ownedResourceTypes: z.array(z.string().min(1)).min(1),
  eventTypes: z.array(z.string().min(1)).default([]),
  resourceSchemas: z.record(z.string(), z.string().min(1)).default({}),
  eventSchemas: z.record(z.string(), z.string().min(1)).default({}),
  capabilities: z.array(z.string().min(1)).default([]),
  reads: z.array(z.string().min(1)).default([]),
  intents: z.array(z.string().min(1)).default([]),
  invariants: z.array(z.string().min(1)).default([]),
  policyRequirements: z.array(z.string().min(1)).default([]),
  policyHooks: z.array(z.string().min(1)).default([]),
  referenceTypes: z.array(z.string().min(1)).default([]),
  projectionIds: z.array(z.string().min(1)).default([]),
  migrations: z.array(versionSchema).default([]),
  healthChecks: z.array(z.string().min(1)).default([]),
  relatedLedgers: z.array(extensionReferenceSchema).default([]),
  syncProfile: z.string().min(1).optional(),
});

export type DomainLedgerManifest = z.infer<typeof domainLedgerManifestSchema>;
export type DomainLedgerManifestInput = z.input<typeof domainLedgerManifestSchema>;
