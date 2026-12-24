import { randomUUID } from 'node:crypto';
import { chmod, lstat, mkdir, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { dispatchScopedObservationCommand, isScopedObservationCommand, readScopedObservationBinding } from './scoped-observation-cli.js';

const bindingValue = () => ({
  version: 'garden.scoped-observation.binding.v1',
  tenant: 'tenant',
  participant: 'software:reader',
  subject: 'software:reader',
  issuer: 'local-synthetic-issuer',
  audience: 'garden-local-synthetic',
  purpose: 'exact-review-observation',
  expires: Math.floor(Date.now() / 1000) + 3600,
  algorithm: 'Ed25519',
  fingerprint: 'fingerprint',
  participant_public_key: 'cHVibGlj',
  product: {
    target_ledger: 'product',
    credential_id: 'credential:observe-product',
    connection_id: 'connection:observe-product',
    grant_id: 'grant:product',
    scopes: ['ledger.observe-product:product'],
    target_resource: 'product:gate',
    policy_version: 'garden.product.observe.v2',
    allowed_resources: ['product:gate'],
    allowed_increments: ['contains'],
  },
  organisation: {
    target_ledger: 'organisation',
    credential_id: 'credential:observe-entity',
    connection_id: 'connection:observe-entity',
    grant_id: 'grant:organisation',
    scopes: ['ledger.observe-entity:organisation'],
    target_resource: 'goal:one',
    policy_version: 'garden.organisation.entity-observe.v1',
  },
});

const productView = {
  tenant: 'tenant',
  ledger: 'product',
  participant: 'software:reader',
  position: 12,
  node: { id: 'product:gate', name: 'Gate', type: 'product', attributes: { purpose: 'Trust' } },
  children: [{ id: 'goal:one', name: 'One', type: 'goal' }],
  complete: true,
  disclosure: { authority_ledger: 'people', grant: 'grant:product', policy: 'garden.product.observe.v2', purpose: 'exact-review-observation', initial_position: 4, final_position: 4 },
};

const organisationView = {
  tenant: 'tenant',
  ledger: 'organisation',
  participant: 'software:reader',
  position: 8,
  node: { id: 'goal:one', name: 'Goal One', type: 'organisation-goal', attributes: { outcome: 'Outcome' } },
  disclosure: { authority_ledger: 'people', grant: 'grant:organisation', policy: 'garden.organisation.entity-observe.v1', purpose: 'exact-review-observation', initial_position: 5, final_position: 5 },
};

const decisionBindingValue = () => ({
  ...bindingValue(),
  decision: {
    target_ledger: 'decision',
    credential_id: 'credential:observe-decision',
    connection_id: 'connection:observe-decision',
    grant_id: 'grant:decision',
    scopes: ['ledger.observe-decision:decision'],
    target_resource: 'decision:exact-review',
    purpose: 'exact-review-decision-observation',
    policy_version: 'garden.decision.observe.v1',
  },
});

const decisionView = {
  tenant: 'tenant', ledger: 'decision', participant: 'software:reader', position: 14,
  decision: { id: 'decision:exact-review', name: 'Exact review decision', type: 'resolution', attributes: { rationale: 'Because the evidence supports it', outcome: 'Allowed' } },
  relationships: [{ link_id: 'link:decision-evidence', type: 'evidenced-by', from_node_id: 'decision:exact-review', to_node_id: 'content:evidence:one', direction: 'outgoing' }],
  evidence: [{ id: 'decision-evidence:one', title: 'Evidence reference', decision_id: 'decision:exact-review', decision_position: 13, content_ledger: 'content', evidence_id: 'content:evidence:one', evidence_version: 'v1', content_position: 9 }],
  complete: true,
  disclosure: { authority_ledger: 'people', grant: 'grant:decision', policy: 'garden.decision.observe.v1', purpose: 'exact-review-decision-observation', initial_position: 5, final_position: 5 },
};

const jsonResponse = (value: unknown, status = 200): Response => new Response(JSON.stringify(value), { status, headers: { 'content-type': 'application/json' } });

let dir: string;
let marker: string;
let stateDir: string;
beforeEach(async () => {
  marker = randomUUID();
  dir = await mkdtemp(join(await realpath(tmpdir()), 'garden-scoped-cli-test-'));
  await writeFile(join(dir, '.garden-session-marker'), marker);
  stateDir = join(dir, 'state');
  await mkdir(stateDir, { mode: 0o700 });
  await chmod(stateDir, 0o700);
});
afterEach(async () => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  const info = await lstat(dir);
  if (await realpath(dir) !== dir || info.isSymbolicLink() || (typeof process.getuid === 'function' && info.uid !== process.getuid()) || await readFile(join(dir, '.garden-session-marker'), 'utf8') !== marker) throw new Error('Unsafe test cleanup');
  await rm(dir, { recursive: true });
});

async function writeBinding(value: unknown = bindingValue()): Promise<string> {
  const path = join(dir, 'binding.json');
  await writeFile(path, JSON.stringify(value), { mode: 0o600 });
  return path;
}

async function environment(bindingPath: string): Promise<NodeJS.ProcessEnv> {
  return {
    GARDEN_TENANT: 'tenant',
    GARDEN_PRODUCT_API: 'http://127.0.0.1:4101',
    GARDEN_ORGANISATION_API: 'http://127.0.0.1:4102',
    GARDEN_DECISION_API: 'http://127.0.0.1:4103',
    GARDEN_PARTICIPANT_STATE_DIR: stateDir,
    GARDEN_PARTICIPANT_BINDING: bindingPath,
  };
}

const proofFor = () => vi.fn((target: 'product' | 'organisation' | 'decision', origin: string) => async () => `${target}:${origin}`);

describe('bounded scoped observation CLI', () => {
  it('reads only the exact target-scoped binding contract', async () => {
    const valid = await writeBinding();
    expect((await readScopedObservationBinding(valid)).product.grant_id).toBe('grant:product');
    expect((await readScopedObservationBinding(valid)).decision).toBeUndefined();
    const decision = await readScopedObservationBinding(await writeBinding(decisionBindingValue()));
    expect(decision.decision?.purpose).toBe('exact-review-decision-observation');
    await expect(readScopedObservationBinding('relative/binding.json')).rejects.toThrow('absolute');
    await expect(readScopedObservationBinding(await writeBinding({ ...bindingValue(), product: { ...bindingValue().product, scopes: ['ledger.read:product'] } }))).rejects.toThrow('Invalid scoped observation binding');
    await expect(readScopedObservationBinding(await writeBinding({ ...bindingValue(), unexpected: true }))).rejects.toThrow('Invalid scoped observation binding');
    await expect(readScopedObservationBinding(await writeBinding({ ...decisionBindingValue(), decision: { ...decisionBindingValue().decision, purpose: '' } }))).rejects.toThrow('Invalid scoped observation binding');
    await expect(readScopedObservationBinding(await writeBinding({ ...decisionBindingValue(), decision: { ...decisionBindingValue().decision, scopes: ['ledger.observe:decision'] } }))).rejects.toThrow('Invalid scoped observation binding');
    await expect(readScopedObservationBinding(await writeBinding({ ...decisionBindingValue(), decision: { ...decisionBindingValue().decision, allowed_resources: ['decision:exact-review'] } }))).rejects.toThrow('Invalid scoped observation binding');
  });

  it('authenticates Product and Organisation observations independently and preserves provenance', async () => {
    const env = await environment(await writeBinding());
    const proofProvider = proofFor();
    const productFetch = vi.fn(async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      const url = new URL(String(input));
      expect(url.origin).toBe('http://127.0.0.1:4101');
      expect(url.pathname).toBe('/v1/product-observation');
      expect(url.searchParams.get('product')).toBe('product:gate');
      expect(url.searchParams.get('node')).toBe('product:gate');
      expect(url.searchParams.get('authority')).toBe('grant:product');
      expect(url.searchParams.get('purpose')).toBe('exact-review-observation');
      expect(new Headers(init?.headers).get('Garden-Connection')).toBe('connection:observe-product');
      expect(new Headers(init?.headers).get('Authorization')).toBe('Bearer product:http://127.0.0.1:4101');
      return jsonResponse(productView);
    });
    const product = await dispatchScopedObservationCommand('observe-product', [], env, { fetcher: productFetch, proofProvider });
    expect(product).toEqual({ state: 'fresh', value: productView });
    expect(proofProvider).toHaveBeenCalledWith('product', 'http://127.0.0.1:4101');

    const organisationFetch = vi.fn(async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      const url = new URL(String(input));
      expect(url.origin).toBe('http://127.0.0.1:4102');
      expect(url.pathname).toBe('/v1/organisation-observation');
      expect(url.searchParams.get('node')).toBe('goal:one');
      expect(url.searchParams.get('authority')).toBe('grant:organisation');
      expect(new Headers(init?.headers).get('Garden-Connection')).toBe('connection:observe-entity');
      expect(new Headers(init?.headers).get('Authorization')).toBe('Bearer organisation:http://127.0.0.1:4102');
      return jsonResponse(organisationView);
    });
    const organisation = await dispatchScopedObservationCommand('observe-organisation', [], env, { fetcher: organisationFetch, proofProvider });
    expect(organisation).toEqual({ state: 'fresh', value: organisationView });
    expect(proofProvider).toHaveBeenCalledWith('organisation', 'http://127.0.0.1:4102');
  });

  it('authenticates Decision observation independently with exact purpose, scope and provenance', async () => {
    const env = await environment(await writeBinding(decisionBindingValue()));
    const proofProvider = proofFor();
    const fetcher = vi.fn(async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      const url = new URL(String(input));
      expect(url.origin).toBe('http://127.0.0.1:4103');
      expect(url.pathname).toBe('/v1/decision-observation');
      expect([...url.searchParams.keys()].sort()).toEqual(['authority', 'decision', 'purpose']);
      expect(url.searchParams.get('decision')).toBe('decision:exact-review');
      expect(url.searchParams.get('authority')).toBe('grant:decision');
      expect(url.searchParams.get('purpose')).toBe('exact-review-decision-observation');
      expect(init?.redirect).toBe('error');
      const headers = new Headers(init?.headers);
      expect(headers.get('Garden-Connection')).toBe('connection:observe-decision');
      expect(headers.get('Authorization')).toBe('Bearer decision:http://127.0.0.1:4103');
      return jsonResponse(decisionView);
    });
    expect(await dispatchScopedObservationCommand('observe-decision', [], env, { fetcher, proofProvider })).toEqual({ state: 'fresh', value: decisionView });
    expect(proofProvider).toHaveBeenCalledWith('decision', 'http://127.0.0.1:4103');
    expect(fetcher).toHaveBeenCalledOnce();
  });

  it('requires an optional Decision binding and preserves structured Decision outcomes without fallback', async () => {
    const proofProvider = proofFor();
    const withoutDecision = await environment(await writeBinding());
    const unused = vi.fn(async () => new Response('', { status: 500 }));
    await expect(dispatchScopedObservationCommand('observe-decision', [], withoutDecision, { fetcher: unused, proofProvider })).rejects.toThrow('Decision observation binding required');
    expect(unused).not.toHaveBeenCalled();
    const env = await environment(await writeBinding(decisionBindingValue()));
    const missingOrigin = { ...env };
    delete missingOrigin.GARDEN_DECISION_API;
    await expect(dispatchScopedObservationCommand('observe-decision', [], missingOrigin, { fetcher: unused, proofProvider })).rejects.toThrow('GARDEN_DECISION_API is required');
    expect(unused).not.toHaveBeenCalled();
    for (const [status, state] of [[401, 'unauthenticated'], [403, 'restricted'], [503, 'unavailable']] as const) {
      const fetcher = vi.fn(async (input: string | URL | Request): Promise<Response> => {
        expect(new URL(String(input)).pathname).toBe('/v1/decision-observation');
        return new Response('', { status });
      });
      expect(await dispatchScopedObservationCommand('observe-decision', [], env, { fetcher, proofProvider })).toEqual({ state });
      expect(fetcher).toHaveBeenCalledOnce();
    }
    const mismatched = vi.fn(async (input: string | URL | Request): Promise<Response> => {
      expect(new URL(String(input)).pathname).toBe('/v1/decision-observation');
      return jsonResponse({ ...decisionView, disclosure: { ...decisionView.disclosure, purpose: 'other-purpose' } });
    });
    expect(await dispatchScopedObservationCommand('observe-decision', [], env, { fetcher: mismatched, proofProvider })).toEqual({ state: 'unavailable' });
    expect(mismatched).toHaveBeenCalledOnce();
  });

  it('requires explicit Material authority and policy for metadata and content', async () => {
    const env = await environment(await writeBinding());
    const metadata = {
      tenant: 'tenant', ledger: 'product', participant: 'software:reader', position: 12,
      material: { id: 'material:one', node: 'work:one', title: 'Proof' },
      disclosure: { authority_ledger: 'people', node_grant: 'grant:product', node_policy: 'garden.product.observe.v2', material_grant: 'grant:material', material_policy: 'garden.product.material-metadata.v1', purpose: 'exact-review-observation', node_initial_position: 4, node_final_position: 4, material_initial_position: 6, material_final_position: 6 },
    };
    const content = {
      tenant: 'tenant', ledger: 'product', participant: 'software:reader', position: 12,
      material: { id: 'material:one', node: 'work:one', content_base64: 'cHJvb2Y=' },
      disclosure: { authority_ledger: 'people', node_grant: 'grant:product', node_policy: 'garden.product.observe.v2', material_grant: 'grant:content', material_policy: 'garden.product.material-content.v1', purpose: 'exact-review-observation', node_initial_position: 4, node_final_position: 4, material_initial_position: 6, material_final_position: 6 },
    };
    const fetchFor = (expectedPath: string, expectedAuthority: string, expectedPolicy: string, body: unknown) => vi.fn(async (input: string | URL | Request): Promise<Response> => {
      const url = new URL(String(input));
      expect(url.origin).toBe('http://127.0.0.1:4101');
      expect(url.pathname).toBe(expectedPath);
      expect(url.searchParams.get('product')).toBe('product:gate');
      expect(url.searchParams.get('node')).toBe('work:one');
      expect(url.searchParams.get('material')).toBe('material:one');
      expect(url.searchParams.get('node_authority')).toBe('grant:product');
      expect(url.searchParams.get('material_authority')).toBe(expectedAuthority);
      expect(url.searchParams.get('purpose')).toBe('exact-review-observation');
      return jsonResponse(body);
    });
    const proofProvider = proofFor();
    expect(await dispatchScopedObservationCommand('observe-material', ['work:one', 'material:one', 'grant:material', 'garden.product.material-metadata.v1'], env, { fetcher: fetchFor('/v1/product-material-observation', 'grant:material', 'garden.product.material-metadata.v1', metadata), proofProvider })).toEqual({ state: 'fresh', value: metadata });
    expect(await dispatchScopedObservationCommand('observe-material-content', ['work:one', 'material:one', 'grant:content', 'garden.product.material-content.v1'], env, { fetcher: fetchFor('/v1/product-material-content-observation', 'grant:content', 'garden.product.material-content.v1', content), proofProvider })).toEqual({ state: 'fresh', value: content });
  });

  it('composes contribution context through the existing helper without conflating target authority', async () => {
    const env = await environment(await writeBinding());
    const assertion = {
      tenant: 'tenant', ledger: 'product', participant: 'software:reader', position: 12,
      relationship: { id: 'contribution:one', type: 'contributes-to', from: { tenant: 'tenant', ledger: 'product', id: 'product:gate' }, to: { tenant: 'tenant', ledger: 'organisation', id: 'goal:one' } },
      disclosure: { authority_ledger: 'people', node_grant: 'grant:product', node_policy: 'garden.product.observe.v2', relationship_grant: 'grant:relation', relationship_policy: 'garden.product.contribution.v1', purpose: 'exact-review-observation', node_initial_position: 4, node_final_position: 4, relationship_initial_position: 7, relationship_final_position: 7 },
    };
    const proofProvider = proofFor();
    const fetcher = vi.fn(async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      const url = new URL(String(input));
      const headers = new Headers(init?.headers);
      if (url.pathname === '/v1/product-contribution-observation') {
        expect(url.origin).toBe('http://127.0.0.1:4101');
        expect(url.searchParams.get('product')).toBe('product:gate');
        expect(url.searchParams.get('relationship')).toBe('contribution:one');
        expect(url.searchParams.get('node_authority')).toBe('grant:product');
        expect(url.searchParams.get('relationship_authority')).toBe('grant:relation');
        expect(headers.get('Garden-Connection')).toBe('connection:observe-product');
        expect(headers.get('Authorization')).toBe('Bearer product:http://127.0.0.1:4101');
        return jsonResponse(assertion);
      }
      expect(url.pathname).toBe('/v1/organisation-observation');
      expect(url.origin).toBe('http://127.0.0.1:4102');
      expect(url.searchParams.get('node')).toBe('goal:one');
      expect(url.searchParams.get('authority')).toBe('grant:organisation');
      expect(headers.get('Garden-Connection')).toBe('connection:observe-entity');
      expect(headers.get('Authorization')).toBe('Bearer organisation:http://127.0.0.1:4102');
      return jsonResponse(organisationView);
    });
    expect(await dispatchScopedObservationCommand('observe-contribution', ['contribution:one', 'grant:relation', 'garden.product.contribution.v1'], env, { fetcher, proofProvider })).toEqual({ consistency: 'independent-ledger-reads', assertion: { state: 'fresh', value: assertion }, target: { state: 'fresh', value: organisationView } });

    const deniedTarget = vi.fn(async (input: string | URL | Request): Promise<Response> => new URL(String(input)).pathname === '/v1/product-contribution-observation' ? jsonResponse(assertion) : new Response('', { status: 403 }));
    expect(await dispatchScopedObservationCommand('observe-contribution', ['contribution:one', 'grant:relation', 'garden.product.contribution.v1'], env, { fetcher: deniedTarget, proofProvider })).toEqual({ consistency: 'independent-ledger-reads', assertion: { state: 'fresh', value: assertion }, target: { state: 'restricted' } });
  });

  it('preserves restricted, unauthenticated and unavailable outcomes without Ledger-wide fallback', async () => {
    const env = await environment(await writeBinding());
    const proofProvider = proofFor();
    for (const [status, state] of [[401, 'unauthenticated'], [403, 'restricted'], [503, 'unavailable']] as const) {
      const fetcher = vi.fn(async (input: string | URL | Request): Promise<Response> => {
        expect(new URL(String(input)).pathname).toBe('/v1/product-observation');
        return new Response('', { status });
      });
      expect(await dispatchScopedObservationCommand('observe-product', [], env, { fetcher, proofProvider })).toEqual({ state });
      expect(fetcher).toHaveBeenCalledOnce();
    }
    const mismatched = vi.fn(async (input: string | URL | Request): Promise<Response> => {
      expect(new URL(String(input)).pathname).toBe('/v1/product-observation');
      return jsonResponse({ ...productView, disclosure: { ...productView.disclosure, policy: 'wrong' } });
    });
    expect(await dispatchScopedObservationCommand('observe-product', [], env, { fetcher: mismatched, proofProvider })).toEqual({ state: 'unavailable' });
    expect(mismatched.mock.calls.every(([input]) => String(input).startsWith('http://127.0.0.1:4101/v1/product-observation'))).toBe(true);
  });

  it('requires target-bound participant-key proof and does not accept bearer or OAuth fallback', async () => {
    const bindingPath = await writeBinding();
    const tokenEnv = { ...await environment(bindingPath), GARDEN_PARTICIPANT_TOKEN: 'legacy-token' };
    const fetcher = vi.fn(async () => new Response('', { status: 500 }));
    await expect(dispatchScopedObservationCommand('observe-product', [], tokenEnv, { fetcher })).rejects.toThrow('Scoped participant key credential required');
    expect(fetcher).not.toHaveBeenCalled();
    const oauthEnv = { ...await environment(bindingPath), GARDEN_PARTICIPANT_AUTH: 'oidc-dpop' };
    await expect(dispatchScopedObservationCommand('observe-product', [], oauthEnv, { fetcher, proofProvider: proofFor() })).rejects.toThrow('participant-key authentication');
    expect(isScopedObservationCommand('observe-product')).toBe(true);
    expect(await dispatchScopedObservationCommand('node', ['product:gate'], tokenEnv)).toBeUndefined();
  });
});
