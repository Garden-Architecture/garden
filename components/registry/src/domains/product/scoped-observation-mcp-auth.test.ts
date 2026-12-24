import type { IncomingMessage } from 'node:http';
import { describe, expect, it, vi } from 'vitest';
import { createObservationBearerAuthenticator } from './scoped-observation-mcp-auth.js';

const config = { tenant: 'tenant', product: 'product:gate', participant: 'software:reader', purpose: 'review', authority: 'grant:gate', expectedPolicy:'garden.product.observe.v1', connection: 'connection:reader', origin: 'https://127.0.0.1:1234' };
const view = { tenant: 'tenant', ledger: 'product', participant: 'software:reader', position: 19, node: { id: 'product:gate', name: 'Gate', type: 'product' }, children: [], complete: true, disclosure:{authority_ledger:'people',grant:'grant:gate',policy:'garden.product.observe.v1',purpose:'review',initial_position:3,final_position:3} };
const request = (rawHeaders: string[]) => ({ rawHeaders } as IncomingMessage);

describe('MCP bearer preflight', () => {
  it('requires one bearer and relies on the target-scoped Product response', async () => {
    const interests = { put: vi.fn().mockResolvedValue(undefined), release: vi.fn().mockResolvedValue(undefined) };
    const fetcher = vi.fn().mockResolvedValue(new Response(JSON.stringify(view), { status: 200 }));
    const authenticate = createObservationBearerAuthenticator(config, () => interests, fetcher);
    expect((await authenticate(request([]))).state).toBe('unauthenticated');
    expect((await authenticate(request(['Authorization', 'Bearer abc', 'authorization', 'Bearer def']))).state).toBe('unauthenticated');
    expect(fetcher).not.toHaveBeenCalled();
    expect((await authenticate(request(['Authorization', 'Bearer abc.def']))).state).toBe('authenticated');
    const [url, options] = fetcher.mock.calls[0]!;
    expect(new URL(url).origin).toBe(config.origin);
    expect((options.headers as Headers).get('authorization')).toBe('Bearer abc.def');
    expect(options.redirect).toBe('error');
  });
  it('withholds a denied, unavailable or differently attributed target response', async () => {
    const interests = { put: vi.fn().mockResolvedValue(undefined), release: vi.fn().mockResolvedValue(undefined) };
    const fetcher = vi.fn().mockResolvedValueOnce(new Response('', { status: 403 })).mockResolvedValueOnce(new Response('', { status: 503 })).mockResolvedValueOnce(new Response(JSON.stringify({ ...view, participant: 'different' }), { status: 200 }));
    const authenticate = createObservationBearerAuthenticator(config, () => interests, fetcher);
    expect((await authenticate(request(['Authorization', 'Bearer abc']))).state).toBe('restricted');
    expect((await authenticate(request(['Authorization', 'Bearer abc']))).state).toBe('unavailable');
    expect((await authenticate(request(['Authorization', 'Bearer abc']))).state).toBe('unavailable');
  });
});
