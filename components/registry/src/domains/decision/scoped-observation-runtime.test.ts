import { randomUUID } from 'node:crypto';
import { chmod, lstat, mkdir, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { LocalInterests } from '../../core/runtime-store/interests.js';
import { ScopedDecisionObservationRuntime } from './scoped-observation-runtime.js';

const config = { tenant: 'tenant', participant: 'software:reader', purpose: 'decision-review', authority: 'grant:decision', expectedPolicy: 'garden.decision.observe.v1', connection: 'connection:decision', origin: 'http://127.0.0.1:4103' };
const decisionView = {
  tenant: 'tenant', ledger: 'decision', participant: 'software:reader', position: 14,
  decision: { id: 'decision:exact-review', name: 'Exact review decision', type: 'resolution', attributes: { rationale: 'Because the evidence supports it', outcome: 'Allowed' } },
  relationships: [{ link_id: 'link:decision-evidence', type: 'evidenced-by', from_node_id: 'decision:exact-review', to_node_id: 'content:evidence:one', direction: 'outgoing' }],
  evidence: [{ id: 'decision-evidence:one', title: 'Evidence reference', decision_id: 'decision:exact-review', decision_position: 13, content_ledger: 'content', evidence_id: 'content:evidence:one', evidence_version: 'v1', content_position: 9 }],
  complete: true,
  disclosure: { authority_ledger: 'people', grant: 'grant:decision', policy: 'garden.decision.observe.v1', purpose: 'decision-review', initial_position: 5, final_position: 5 },
};

const jsonResponse = (value: unknown, status = 200): Response => new Response(JSON.stringify(value), { status, headers: { 'content-type': 'application/json' } });
const requestURL = (input: string | URL | Request): URL => new URL(input instanceof Request ? input.url : String(input));

let dir: string;
let marker: string;
let stateDir: string;
beforeEach(async () => {
  marker = randomUUID();
  dir = await mkdtemp(join(await realpath(tmpdir()), 'garden-decision-runtime-test-'));
  await writeFile(join(dir, '.garden-session-marker'), marker);
  stateDir = join(dir, 'state');
  await mkdir(stateDir, { mode: 0o700 });
  await chmod(stateDir, 0o700);
});
afterEach(async () => {
  const info = await lstat(dir);
  if (await realpath(dir) !== dir || info.isSymbolicLink() || (typeof process.getuid === 'function' && info.uid !== process.getuid()) || await readFile(join(dir, '.garden-session-marker'), 'utf8') !== marker) throw new Error('Unsafe test cleanup');
  await rm(dir, { recursive: true });
});

describe('scoped Decision observation Runtime', () => {
  it('keeps Decision interests independent and releases only the exact interest without dereferencing evidence', async () => {
    const interests = new LocalInterests(stateDir, config.participant);
    const expiry = new Date(Date.now() + 60_000);
    const unrelated = [
      { id: 'product-observation:unrelated', tenant: 'tenant', ledger: 'product', root: 'product:gate', relationship: 'contains', purpose: 'product-review', reason: 'software', expiresAt: expiry.toISOString() },
      { id: 'organisation-observation:unrelated', tenant: 'tenant', ledger: 'organisation', root: 'goal:one', relationship: 'self', purpose: 'organisation-review', reason: 'software', expiresAt: expiry.toISOString() },
      { id: 'decision-observation:other-scope', tenant: 'tenant', ledger: 'decision', root: 'decision:exact-review', relationship: 'self', purpose: 'other-review', reason: 'software', expiresAt: expiry.toISOString() },
    ];
    for (const interest of unrelated) await interests.put(interest);
    const request = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      const url = requestURL(input);
      expect(url.origin).toBe('http://127.0.0.1:4103');
      expect(url.pathname).toBe('/v1/decision-observation');
      expect([...url.searchParams.keys()].sort()).toEqual(['authority', 'decision', 'purpose']);
      expect(url.searchParams.get('decision')).toBe('decision:exact-review');
      expect(url.searchParams.get('authority')).toBe('grant:decision');
      expect(url.searchParams.get('purpose')).toBe('decision-review');
      expect(init?.method).toBe('GET');
      expect(init?.redirect).toBe('error');
      expect(new Headers(init?.headers).get('Garden-Connection')).toBe('connection:decision');
      return jsonResponse(decisionView);
    };
    let calls = 0;
    const runtime = new ScopedDecisionObservationRuntime(config, interests, async (input, init) => { calls++; return request(input, init); });
    expect(await runtime.acquire('decision:exact-review', expiry)).toEqual({ state: 'fresh', value: decisionView });
    expect(calls).toBe(1);
    const active = await interests.active(new Date(expiry.getTime() - 1000));
    const decisionInterest = active.find((item) => item.id.startsWith('decision-observation:') && item.id !== 'decision-observation:other-scope');
    expect(decisionInterest).toMatchObject({ ledger: 'decision', root: 'decision:exact-review', relationship: 'self', purpose: 'decision-review' });
    await runtime.release('decision:exact-review');
    expect((await interests.active(new Date(expiry.getTime() - 1000))).map((item) => item.id)).toEqual(unrelated.map((item) => item.id));
  });

  it('preserves restricted, unauthenticated and unavailable outcomes without Ledger-wide fallback', async () => {
    for (const [status, state] of [[401, 'unauthenticated'], [403, 'restricted'], [503, 'unavailable'], [404, 'unavailable']] as const) {
      let calls = 0;
      const runtime = new ScopedDecisionObservationRuntime(config, { put: async () => {}, release: async () => {} }, async (input) => {
        calls++;
        expect(requestURL(input).pathname).toBe('/v1/decision-observation');
        return new Response('', { status });
      });
      expect(await runtime.acquire('decision:exact-review', new Date(Date.now() + 60_000))).toEqual({ state });
      expect(calls).toBe(1);
    }
  });

  it('rejects source identity, disclosure policy, relationship and evidence mismatches', async () => {
    const variants: unknown[] = [
      { ...decisionView, tenant: 'other' },
      { ...decisionView, participant: 'software:other' },
      { ...decisionView, ledger: 'product' },
      { ...decisionView, decision: { ...decisionView.decision, id: 'decision:other' } },
      { ...decisionView, decision: { ...decisionView.decision, type: 'product' } },
      { ...decisionView, disclosure: { ...decisionView.disclosure, grant: 'grant:other' } },
      { ...decisionView, disclosure: { ...decisionView.disclosure, policy: 'garden.decision.observe.v2' } },
      { ...decisionView, disclosure: { ...decisionView.disclosure, purpose: 'other-purpose' } },
      { ...decisionView, disclosure: { ...decisionView.disclosure, final_position: 4 } },
      { ...decisionView, relationships: [{ ...decisionView.relationships[0], direction: 'incoming' }] },
      { ...decisionView, relationships: [{ ...decisionView.relationships[0], from_node_id: 'decision:other' }] },
      { ...decisionView, evidence: [{ ...decisionView.evidence[0], decision_id: 'decision:other' }] },
      { ...decisionView, evidence: [{ ...decisionView.evidence[0], content_ledger: 'product' }] },
    ];
    for (const variant of variants) {
      const runtime = new ScopedDecisionObservationRuntime(config, { put: async () => {}, release: async () => {} }, async () => jsonResponse(variant));
      expect(await runtime.acquire('decision:exact-review', new Date(Date.now() + 60_000))).toEqual({ state: 'unavailable' });
    }
    const incomplete = new ScopedDecisionObservationRuntime(config, { put: async () => {}, release: async () => {} }, async () => jsonResponse({ ...decisionView, complete: false }));
    expect(await incomplete.acquire('decision:exact-review', new Date(Date.now() + 60_000))).toEqual({ state: 'fresh', value: { ...decisionView, complete: false } });
  });

  it('keeps independent interest owners and qualified references exact', async () => {
    const added: { id: string }[] = [];
    const removed: string[] = [];
    const runtime = new ScopedDecisionObservationRuntime(config, { put: async (item) => { added.push(item as { id: string }); }, release: async (id) => { removed.push(id); } }, async () => new Response('', { status: 403 }));
    const expiry = new Date(Date.now() + 60_000);
    await runtime.acquire('decision:exact-review', expiry, 'relation:a');
    await runtime.acquire('decision:exact-review', expiry, 'relation:b');
    expect(added[0]!.id).not.toBe(added[1]!.id);
    await runtime.release('decision:exact-review', 'relation:a');
    expect(removed).toEqual([added[0]!.id]);
    let calls = 0;
    const qualified = new ScopedDecisionObservationRuntime(config, { put: async () => {}, release: async () => {} }, async () => { calls++; return new Response('', { status: 403 }); });
    expect(await qualified.acquireQualified({ tenant: 'other', ledger: 'decision', id: 'decision:exact-review' }, expiry)).toEqual({ state: 'unavailable' });
    expect(await qualified.acquireQualified({ tenant: 'tenant', ledger: 'product', id: 'decision:exact-review' }, expiry)).toEqual({ state: 'unavailable' });
    expect(calls).toBe(0);
    expect(await qualified.acquireQualified({ tenant: 'tenant', ledger: 'decision', id: 'decision:exact-review' }, expiry)).toEqual({ state: 'restricted' });
    expect(calls).toBe(1);
    expect(() => new ScopedDecisionObservationRuntime({ ...config, expectedPolicy: 'garden.decision.observe.v2' }, { put: async () => {}, release: async () => {} })).toThrow('Unsupported Decision observation policy');
  });
});
