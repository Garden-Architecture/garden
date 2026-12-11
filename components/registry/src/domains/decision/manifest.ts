import { z } from 'zod';
import { domainLedgerManifestSchema } from '../../core/extensions/manifest.js';

const base = z.object({ title: z.string().min(1), summary: z.string().min(1), provenance: z.record(z.string(), z.unknown()) });
export const decisionResourceSchemas = {
  proposal: base.extend({ desiredChange: z.string().min(1), options: z.array(z.string()).default([]) }),
  option: base.extend({ proposalAddress: z.string(), assumptions: z.array(z.string()).default([]) }),
  plan: base.extend({ proposalAddress: z.string(), planHash: z.string().regex(/^[a-f0-9]{64}$/), expiresAt: z.string().datetime(), operations: z.array(z.record(z.string(), z.unknown())).min(1) }),
  recommendation: base.extend({ planAddress: z.string(), recommendedOption: z.string() }),
  resolution: base.extend({ planAddress: z.string(), planHash: z.string().regex(/^[a-f0-9]{64}$/), outcome: z.enum(['approved', 'rejected', 'expired', 'conditional']), conditions: z.array(z.string()).default([]), authorityReport: z.string(), policyReport: z.string() }),
  dissent: base.extend({ resolutionAddress: z.string(), participantAddress: z.string(), reason: z.string() }),
  evidence: base.extend({ resolutionAddress: z.string(), implementationAddress: z.string().optional() }),
  reversal: base.extend({ resolutionAddress: z.string(), reason: z.string(), supersedingResolutionAddress: z.string().optional() }),
};

export const decisionLedgerManifest = domainLedgerManifestSchema.parse({
  kind: 'domain-ledger', contractVersion: '1', ledgerId: 'decision', displayName: 'Decision Ledger', version: '1.0.0', schemaVersion: '1.0.0',
  purpose: 'Durable proposals, exact plans, recommendations, resolutions, dissent, evidence, supersession and reversal.',
  ownedResourceTypes: Object.keys(decisionResourceSchemas), eventTypes: ['decision.resource.created', 'decision.resource.amended', 'decision.resource.retired'],
  resourceSchemas: Object.fromEntries(Object.keys(decisionResourceSchemas).map((key) => [key, `futurematic.decision.${key}.v1`])),
  capabilities: ['read', 'history', 'plan', 'apply', 'resolve'], reads: ['resource', 'history'], intents: ['create', 'amend', 'retire', 'resolve', 'reverse'],
  invariants: ['resolution binds exact plan hash', 'dissent is never erased', 'reversal appends'], policyRequirements: ['decision.resolve'],
  policyHooks: ['before-resolution', 'before-apply'], referenceTypes: ['decides', 'implements', 'evidenced-by', 'supersedes'], projectionIds: ['decision.timeline.v1'], migrations: ['1.0.0'], healthChecks: ['kernel-authority'],
});

export function resolutionApplies(resolution: z.infer<typeof decisionResourceSchemas.resolution>, planHash: string): boolean {
  return resolution.outcome === 'approved' && resolution.planHash === planHash;
}
