import { domainLedgerManifestSchema } from '../../core/extensions/manifest.js';

// Bounded reference implementation manifest; it does not claim a universal
// Organisation domain standard or expand the Ledger's authority.
export const organisationLedgerManifest=domainLedgerManifestSchema.parse({
  kind:'domain-ledger',contractVersion:'1',ledgerId:'organisation',displayName:'Organisation Ledger',version:'1.0.0',schemaVersion:'1.0.0',
  purpose:'Organisation identity, purpose, goals and independently governed assertions.',
  ownedResourceTypes:['organisation','organisation-goal','relationship'],eventTypes:[],
  resourceSchemas:{organisation:'garden.organisation.v1','organisation-goal':'garden.organisation.goal.v1',relationship:'garden.organisation.relationship.v1'},
  capabilities:['read','history','plan','apply'],reads:['resource','history'],intents:['create','amend','retire'],
  invariants:['Goal relationships are not required to form a tree'],policyRequirements:['organisation.write'],policyHooks:['before-plan','before-apply'],
  referenceTypes:['contributes-to','expects-product'],projectionIds:[],migrations:[],healthChecks:['kernel-authority'],
});
