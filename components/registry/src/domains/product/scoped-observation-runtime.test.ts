import { describe, expect, it, vi } from 'vitest';
import { ScopedObservationRuntime } from './scoped-observation-runtime.js';

const config = { tenant: 'tenant', product: 'product:gate', participant: 'software:reader', purpose: 'review', authority: 'grant:gate', expectedPolicy: 'garden.product.observe.v1', connection: 'connection:reader', origin: 'https://127.0.0.1:1234' };
const view = { tenant: 'tenant', ledger: 'product', participant: 'software:reader', position: 18, node: { id: 'product:gate', name: 'Gate', type: 'product', attributes: { purpose: 'Trust' } }, children: [{ id: 'goal:gate', name: 'Trust', type: 'goal' }], complete: true, disclosure: { authority_ledger:'people', grant:'grant:gate', policy:'garden.product.observe.v1', purpose:'review', initial_position:3, final_position:3 } };
const future = () => new Date(Date.now() + 60_000);

describe('scoped Product observation Runtime', () => {
  it('acquires only the requested context and records a releasable local interest', async () => {
    const interests = { put: vi.fn().mockResolvedValue(undefined), release: vi.fn().mockResolvedValue(undefined) };
    const request = vi.fn().mockImplementation(async () => new Response(JSON.stringify(view), { status: 200 }));
    const runtime = new ScopedObservationRuntime(config, interests, request);
    const result = await runtime.acquire('product:gate', future());
    expect(result).toEqual({ state: 'fresh', value: view });
    const [url, options] = request.mock.calls[0]!;
    expect(new URL(url).searchParams.get('product')).toBe('product:gate');
    expect(options.method).toBe('GET');
    expect(options.headers['Garden-Connection']).toBe(config.connection);
    expect(interests.put).toHaveBeenCalledOnce();
    await runtime.release('product:gate');
    expect(interests.release).toHaveBeenCalledWith(interests.put.mock.calls[0]![0].id);
  });
  it('distinguishes refusal and outage and withholds mismatched context', async () => {
    const interests = { put: vi.fn().mockResolvedValue(undefined), release: vi.fn().mockResolvedValue(undefined) };
    const request = vi.fn().mockResolvedValueOnce(new Response('', { status: 403 })).mockRejectedValueOnce(new Error('offline')).mockResolvedValueOnce(new Response(JSON.stringify({ ...view, tenant: 'other' }), { status: 200 })).mockResolvedValueOnce(new Response(JSON.stringify({ ...view, participant: 'other' }), { status: 200 }));
    const runtime = new ScopedObservationRuntime(config, interests, request);
    expect(await runtime.acquire('product:gate', future())).toEqual({ state: 'restricted' });
    expect(await runtime.acquire('product:gate', future())).toEqual({ state: 'unavailable' });
    expect(await runtime.acquire('product:gate', future())).toEqual({ state: 'unavailable' });
    expect(await runtime.acquire('product:gate', future())).toEqual({ state: 'unavailable' });
  });
  it('rejects remote origins unless explicitly enabled and never uses insecure remote HTTP', () => {
    const interests = { put: vi.fn(), release: vi.fn() };
    expect(() => new ScopedObservationRuntime({ ...config, origin: 'https://example.com' }, interests, fetch)).toThrow();
    expect(() => new ScopedObservationRuntime({ ...config, origin: 'http://example.com', allowRemote: true }, interests, fetch)).toThrow();
  });
  it('keeps overlapping authorities distinct and requires selected v2 provenance', async () => {
    const interests = { put: vi.fn().mockResolvedValue(undefined), release: vi.fn().mockResolvedValue(undefined) };
    const request = vi.fn().mockImplementation(async () => new Response(JSON.stringify(view), { status: 200 }));
    const first = new ScopedObservationRuntime(config, interests, request);
    const second = new ScopedObservationRuntime({ ...config, authority:'grant:narrow', expectedPolicy:'garden.product.observe.v2' }, interests, request);
    expect((await first.acquire('product:gate', future())).state).toBe('fresh');
    expect((await second.acquire('product:gate', future())).state).toBe('unavailable');
    expect(interests.put.mock.calls[0]![0].id).not.toBe(interests.put.mock.calls[1]![0].id);
    await first.release('product:gate');
    expect(interests.release).toHaveBeenCalledWith(interests.put.mock.calls[0]![0].id);
  });
  it('requires both exact disclosure grants and policies for Material metadata', async () => {
    const interests = { put: vi.fn(), release: vi.fn() };
    const material = { tenant: 'tenant', ledger: 'product', participant: 'software:reader', position: 18, material: { id: 'material:proof', node: 'product:gate', title: 'Proof' }, disclosure: { authority_ledger: 'people', node_grant: 'grant:gate', node_policy: 'garden.product.observe.v1', material_grant: 'grant:material', material_policy: 'garden.product.material-metadata.v1', purpose: 'review', node_initial_position: 3, node_final_position: 4, material_initial_position: 3, material_final_position: 4 } };
    const request = vi.fn()
      .mockResolvedValueOnce(new Response(JSON.stringify(material)))
      .mockResolvedValueOnce(new Response(JSON.stringify({ ...material, disclosure: { ...material.disclosure, material_grant: 'grant:other' } })))
      .mockResolvedValueOnce(new Response(JSON.stringify({ ...material, material: { ...material.material, content_ref: 'secret' } })))
      .mockResolvedValueOnce(new Response('', { status: 403 }));
    const runtime = new ScopedObservationRuntime(config, interests, request);
    const read = () => runtime.acquireMaterial('product:gate', 'material:proof', 'grant:material', 'garden.product.material-metadata.v1');
    expect(await read()).toEqual({ state: 'fresh', value: material });
    expect(await read()).toEqual({ state: 'unavailable' });
    expect(await read()).toEqual({ state: 'unavailable' });
    expect(await read()).toEqual({ state: 'restricted' });
    expect(interests.put).not.toHaveBeenCalled();
  });
  it('requires independent content authority and rejects malformed content responses', async () => {
    const interests = { put: vi.fn(), release: vi.fn() };
    const content = { tenant: 'tenant', ledger: 'product', participant: 'software:reader', position: 18, material: { id: 'material:proof', node: 'product:gate', content_base64: 'cHJvb2Y=' }, disclosure: { authority_ledger: 'people', node_grant: 'grant:gate', node_policy: 'garden.product.observe.v1', material_grant: 'grant:content', material_policy: 'garden.product.material-content.v1', purpose: 'review', node_initial_position: 3, node_final_position: 4, material_initial_position: 3, material_final_position: 4 } };
    const request = vi.fn()
      .mockResolvedValueOnce(new Response(JSON.stringify(content)))
      .mockResolvedValueOnce(new Response(JSON.stringify({ ...content, disclosure: { ...content.disclosure, node_policy: 'wrong' } })))
      .mockResolvedValueOnce(new Response(JSON.stringify({ ...content, material: { ...content.material, content_base64: 'not base64' } })))
      .mockResolvedValueOnce(new Response('', { status: 403 }));
    const runtime = new ScopedObservationRuntime(config, interests, request);
    const read = () => runtime.acquireMaterialContent('product:gate', 'material:proof', 'grant:content', 'garden.product.material-content.v1');
    expect(await read()).toEqual({ state: 'fresh', value: content });
    expect(await read()).toEqual({ state: 'unavailable' });
    expect(await read()).toEqual({ state: 'unavailable' });
    expect(await read()).toEqual({ state: 'restricted' });
    expect(interests.put).not.toHaveBeenCalled();
  });
  it('accepts only the selected contribution assertion and never reads its target', async () => {
    const interests = { put: vi.fn(), release: vi.fn() };
    const assertion = { tenant: 'tenant', ledger: 'product', participant: 'software:reader', position: 18, relationship: { id: 'contribution:one', type: 'contributes-to', from: {tenant:'tenant',ledger:'product',id:'product:gate'}, to: {tenant:'other',ledger:'organisation',id:'goal:one'} }, disclosure: { authority_ledger:'people', node_grant:'grant:gate',node_policy:'garden.product.observe.v1',relationship_grant:'grant:relation',relationship_policy:'garden.product.contribution.v1',purpose:'review',node_initial_position:3,node_final_position:4,relationship_initial_position:3,relationship_final_position:4 } };
    const request = vi.fn().mockResolvedValueOnce(new Response(JSON.stringify(assertion))).mockResolvedValueOnce(new Response(JSON.stringify({ ...assertion, relationship: { ...assertion.relationship, from: { ...assertion.relationship.from, id: 'other-product' } } })));
    const runtime = new ScopedObservationRuntime(config, interests, request);
    const read = () => runtime.acquireContribution('contribution:one','grant:relation','garden.product.contribution.v1');
    expect(await read()).toEqual({state:'fresh',value:assertion});
    expect(await read()).toEqual({state:'unavailable'});
    expect(request).toHaveBeenCalledTimes(2);
    expect(interests.put).not.toHaveBeenCalled();
  });
});
