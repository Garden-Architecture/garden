import type { ScopedObservationRuntime, ScopedContributionResult } from './scoped-observation-runtime.js';
import type { ScopedOrganisationObservationRuntime, OrganisationObservationResult } from '../organisation/scoped-observation-runtime.js';
import { createHash } from 'node:crypto';

function interestOwner(assertion: Extract<ScopedContributionResult,{state:'fresh'}>, authority:string, policy:string):string {
  const from=assertion.value.relationship.from;
  return createHash('sha256').update(JSON.stringify([assertion.value.tenant,assertion.value.participant,from.tenant,from.ledger,from.id,assertion.value.relationship.id,authority,policy])).digest('hex');
}

function sameTarget(a:{tenant:string;ledger:string;id:string},b:{tenant:string;ledger:string;id:string}):boolean {
  return a.tenant===b.tenant && a.ledger===b.ledger && a.id===b.id;
}

// This working view combines independent observations, not an atomic snapshot.
// The relationship's disclosure never supplies authority for its target.
// A caller refreshing an earlier view supplies its prior assertion so its
// dependent target interest can be released if the assertion changes.
export async function acquireContributionContext(
  product: ScopedObservationRuntime,
  organisation: ScopedOrganisationObservationRuntime,
  relationship: string,
  relationshipAuthority: string,
  expectedRelationshipPolicy: string,
  expiresAt: Date,
  previous?: ScopedContributionResult,
): Promise<{ consistency: 'independent-ledger-reads'; assertion: ScopedContributionResult; target?: OrganisationObservationResult }> {
  const assertion = await product.acquireContribution(relationship, relationshipAuthority, expectedRelationshipPolicy, expiresAt);
  if (previous?.state === 'fresh' && (assertion.state !== 'fresh' || interestOwner(previous,relationshipAuthority,expectedRelationshipPolicy) !== interestOwner(assertion,relationshipAuthority,expectedRelationshipPolicy) || !sameTarget(previous.value.relationship.to,assertion.value.relationship.to))) {
    await organisation.release(previous.value.relationship.to.id,interestOwner(previous,relationshipAuthority,expectedRelationshipPolicy));
  }
  if (assertion.state !== 'fresh') return { consistency: 'independent-ledger-reads', assertion };
  let target = await organisation.acquireQualified(assertion.value.relationship.to, expiresAt, interestOwner(assertion,relationshipAuthority,expectedRelationshipPolicy));
  if (target.state === 'fresh' && target.value.participant !== assertion.value.participant) target = { state: 'unavailable' };
  return { consistency: 'independent-ledger-reads', assertion, target };
}

export async function releaseContributionContext(product:ScopedObservationRuntime,organisation:ScopedOrganisationObservationRuntime,relationship:string,authority:string,policy:string,previous?:ScopedContributionResult):Promise<void> {
  await product.releaseContribution(relationship,authority,policy);
  if(previous?.state==='fresh')await organisation.release(previous.value.relationship.to.id,interestOwner(previous,authority,policy));
}
