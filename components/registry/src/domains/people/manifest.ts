import { z } from 'zod';
import { domainLedgerManifestSchema } from '../../core/extensions/manifest.js';

const base = z.object({ name: z.string().min(1), provenance: z.record(z.string(), z.unknown()) });
const interval = { effectiveFrom: z.string().datetime(), effectiveUntil: z.string().datetime().optional(), revokedAt: z.string().datetime().optional() };
export const peopleResourceSchemas = {
  person: base.extend({ externalIdentities: z.array(z.object({ provider: z.string(), subject: z.string(), tenantScope: z.string() })).default([]) }),
  organisation: base.extend({ organisationType: z.string().min(1) }),
  team: base.extend({ organisationAddress: z.string() }),
  role: base.extend({ organisationAddress: z.string(), permissions: z.array(z.string()).default([]) }),
  responsibility: base.extend({ participantAddress: z.string(), scopeAddress: z.string(), roleAddress: z.string(), ...interval }),
  delegation: base.extend({ delegatorAddress: z.string(), delegateAddress: z.string(), scopeAddress: z.string(), permissions: z.array(z.string()).min(1), evidence: z.array(z.string()).default([]), ...interval }),
};
export type Delegation = z.infer<typeof peopleResourceSchemas.delegation>;
export function delegationActive(delegation: Delegation, at: string): boolean {
  const instant = Date.parse(at);
  return Date.parse(delegation.effectiveFrom) <= instant && (!delegation.effectiveUntil || Date.parse(delegation.effectiveUntil) > instant) && (!delegation.revokedAt || Date.parse(delegation.revokedAt) > instant);
}

export const peopleLedgerManifest = domainLedgerManifestSchema.parse({
  kind: 'domain-ledger', contractVersion: '1', ledgerId: 'people', displayName: 'People Ledger', version: '1.0.0', schemaVersion: '1.0.0',
  purpose: 'People, organisations, teams, roles, responsibilities and time-bounded authority without employment assumptions.', ownedResourceTypes: Object.keys(peopleResourceSchemas),
  eventTypes: ['people.resource.created', 'people.resource.amended', 'people.resource.retired'], resourceSchemas: Object.fromEntries(Object.keys(peopleResourceSchemas).map((key) => [key, `futurematic.people.${key}.v1`])),
  capabilities: ['read', 'history', 'plan', 'apply', 'read-authority'], reads: ['resource', 'authority-at'], intents: ['create', 'amend', 'revoke', 'relink-external-identity'],
  invariants: ['authority is time-bounded', 'revocation appends', 'organisation boundaries are explicit'], policyRequirements: ['people.write'], policyHooks: ['before-delegation'],
  referenceTypes: ['member-of', 'responsible-for', 'delegates-to', 'identified-by'], projectionIds: ['people.authority.v1'], migrations: ['1.0.0'], healthChecks: ['kernel-authority'],
});
