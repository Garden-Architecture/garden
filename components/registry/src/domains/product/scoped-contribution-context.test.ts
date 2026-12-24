import { expect, it, vi } from 'vitest';
import type { ScopedObservationRuntime } from './scoped-observation-runtime.js';
import type { ScopedOrganisationObservationRuntime } from '../organisation/scoped-observation-runtime.js';
import { acquireContributionContext, releaseContributionContext } from './scoped-contribution-context.js';

it('does not fetch a target when its assertion is restricted, and preserves partial outcomes', async () => {
  const readAssertion = vi.fn().mockResolvedValueOnce({state:'restricted'}).mockResolvedValueOnce({state:'fresh',value:{tenant:'tenant',participant:'participant',relationship:{id:'relation:one',from:{tenant:'tenant',ledger:'product',id:'product:one'},to:{tenant:'tenant',ledger:'organisation',id:'goal:one'}}}});
  const readTarget = vi.fn().mockResolvedValue({state:'restricted'});
  const product = {acquireContribution:readAssertion} as unknown as ScopedObservationRuntime;
  const organisation = {acquireQualified:readTarget} as unknown as ScopedOrganisationObservationRuntime;
  const read = () => acquireContributionContext(product,organisation,'relation:one','grant:one','policy:one',new Date(Date.now()+60_000));
  expect(await read()).toEqual({consistency:'independent-ledger-reads',assertion:{state:'restricted'}});
  expect(readTarget).not.toHaveBeenCalled();
  expect(await read()).toMatchObject({consistency:'independent-ledger-reads',assertion:{state:'fresh'},target:{state:'restricted'}});
  expect(readTarget).toHaveBeenCalledOnce();
});

it('withholds an otherwise fresh target acquired under a different participant', async () => {
  const product = {acquireContribution:vi.fn().mockResolvedValue({state:'fresh',value:{tenant:'tenant',participant:'first',relationship:{id:'relation:one',from:{tenant:'tenant',ledger:'product',id:'product:one'},to:{tenant:'tenant',ledger:'organisation',id:'goal:one'}}}})} as unknown as ScopedObservationRuntime;
  const organisation = {acquireQualified:vi.fn().mockResolvedValue({state:'fresh',value:{participant:'second',node:{id:'goal:one'}}})} as unknown as ScopedOrganisationObservationRuntime;
  const result = await acquireContributionContext(product,organisation,'relation:one','grant:one','policy:one',new Date(Date.now()+60_000));
  expect(result.target).toEqual({state:'unavailable'});
});

it('releases only the dependent target interest when the assertion is no longer available', async () => {
  const previous = {state:'fresh' as const,value:{tenant:'tenant',participant:'participant',relationship:{id:'relation:one',from:{tenant:'tenant',ledger:'product',id:'product:one'},to:{tenant:'tenant',ledger:'organisation',id:'goal:one'}}}};
  const releaseTarget=vi.fn().mockResolvedValue(undefined);
  const releaseRelation=vi.fn().mockResolvedValue(undefined);
  const product={acquireContribution:vi.fn().mockResolvedValue({state:'restricted'}),releaseContribution:releaseRelation} as unknown as ScopedObservationRuntime;
  const organisation={acquireQualified:vi.fn(),release:releaseTarget} as unknown as ScopedOrganisationObservationRuntime;
  const prior=previous as unknown as Parameters<typeof acquireContributionContext>[6];
  const result=await acquireContributionContext(product,organisation,'relation:one','grant:one','policy:one',new Date(Date.now()+60_000),prior);
  expect(result.assertion.state).toBe('restricted');
  expect(releaseTarget).toHaveBeenCalledOnce();
  expect(releaseTarget.mock.calls[0]![0]).toBe('goal:one');
  await releaseContributionContext(product,organisation,'relation:one','grant:one','policy:one',prior);
  expect(releaseRelation).toHaveBeenCalledOnce();
  expect(releaseTarget.mock.calls[1]).toEqual(releaseTarget.mock.calls[0]);
});

it('treats qualified references as equal regardless of JSON field order', async () => {
  const first={state:'fresh' as const,value:{tenant:'tenant',participant:'participant',relationship:{id:'relation:one',from:{tenant:'tenant',ledger:'product',id:'product:one'},to:{tenant:'tenant',ledger:'organisation',id:'goal:one'}}}};
  const second={state:'fresh' as const,value:{tenant:'tenant',participant:'participant',relationship:{id:'relation:one',from:{id:'product:one',ledger:'product',tenant:'tenant'},to:{id:'goal:one',ledger:'organisation',tenant:'tenant'}}}};
  const release=vi.fn();
  const product={acquireContribution:vi.fn().mockResolvedValue(second)} as unknown as ScopedObservationRuntime;
  const organisation={acquireQualified:vi.fn().mockResolvedValue({state:'restricted'}),release} as unknown as ScopedOrganisationObservationRuntime;
  await acquireContributionContext(product,organisation,'relation:one','grant:one','policy:one',new Date(Date.now()+60_000),first as unknown as Parameters<typeof acquireContributionContext>[6]);
  expect(release).not.toHaveBeenCalled();
});
