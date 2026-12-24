import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ScopedObservationRuntime } from './scoped-observation-runtime.js';
import { createScopedObservationHttpHandler } from './scoped-observation-mcp-http.js';

let listener: Server | undefined;
afterEach(async () => { if (listener) await new Promise<void>((resolve) => listener!.close(() => resolve())); listener = undefined; });

describe('authenticated scoped MCP transport', () => {
  it('checks each request, restricts tools and rejects unauthenticated callers', async () => {
    const interests = { put: vi.fn().mockResolvedValue(undefined), release: vi.fn().mockResolvedValue(undefined) };
    const view = { tenant: 'tenant', ledger: 'product', participant: 'reader', position: 18, node: { id: 'p', name: 'Gate', type: 'product' }, children: [], complete: true, disclosure:{authority_ledger:'people',grant:'grant',policy:'garden.product.observe.v1',purpose:'review',initial_position:3,final_position:3} };
    const runtime = new ScopedObservationRuntime({ tenant: 'tenant', product: 'p', participant: 'reader', purpose: 'review', authority: 'grant', expectedPolicy:'garden.product.observe.v1', connection: 'connection', origin: 'http://127.0.0.1:1234' }, interests, async () => new Response(JSON.stringify(view), { status: 200 }));
    let handler: ReturnType<typeof createScopedObservationHttpHandler>;
    listener = createServer((req, res) => { void handler(req, res); });
    await new Promise<void>((resolve) => listener!.listen(0, '127.0.0.1', resolve));
    const port = (listener.address() as AddressInfo).port, host = `127.0.0.1:${port}`;
    const authenticate = vi.fn(async (req) => req.headers.authorization === 'Bearer test' ? { state: 'authenticated' as const, runtime, productRoot: 'p' } : { state: 'unauthenticated' as const });
    handler = createScopedObservationHttpHandler(authenticate, [host], [], 'https://example.invalid/.well-known/oauth-protected-resource', { resource: 'https://example.invalid/mcp', authorizationServers: ['https://issuer.invalid'] });
    const base = `http://${host}/mcp`;
    const metadata = await fetch(`http://${host}/.well-known/oauth-protected-resource`);
    expect(metadata.status).toBe(200);
    expect(await metadata.json()).toEqual({ resource: 'https://example.invalid/mcp', authorization_servers: ['https://issuer.invalid'], scopes_supported: ['ledger.observe-product:product'] });
    expect((await fetch(`http://${host}/.well-known/oauth-protected-resource`, { headers: { origin: 'https://untrusted.invalid' } })).status).toBe(403);
    expect(authenticate).not.toHaveBeenCalled();
    const missing = await fetch(base, { method: 'POST', body: '{}' });
    expect(missing.status).toBe(401);
    expect(missing.headers.get('www-authenticate')).toContain('https://example.invalid/.well-known/oauth-protected-resource');
    expect((await fetch(base, { method: 'POST', headers: { authorization: 'Bearer test', origin: 'https://untrusted.invalid' }, body: '{}' })).status).toBe(403);
    expect((await fetch(base, { method: 'GET', headers: { authorization: 'Bearer test' } })).status).toBe(404);
    const client = new Client({ name: 'independent', version: '1' });
    const transport = new StreamableHTTPClientTransport(new URL(base), { requestInit: { headers: { authorization: 'Bearer test' } } });
    await client.connect(transport);
    try {
      const tools = await client.listTools();
      expect(tools.tools.map((tool) => tool.name)).toEqual(['read_product_context']);
      expect(tools.tools[0]?._meta?.securitySchemes).toEqual([{ type: 'oauth2', scopes: ['ledger.observe-product:product'] }]);
      const result = await client.callTool({ name: 'read_product_context', arguments: {} });
      expect(result.isError).not.toBe(true);
      expect(JSON.parse((result.content as { text: string }[])[0]!.text).node.id).toBe('p');
      expect(authenticate.mock.calls.length).toBeGreaterThanOrEqual(3);
    } finally { await client.close(); }
  });

  it('rejects untrusted or inconsistent discovery configuration', () => {
    const auth = async () => ({ state: 'unauthenticated' as const });
    expect(() => createScopedObservationHttpHandler(auth, ['example.invalid'], [], undefined, { resource: 'https://example.invalid/mcp', authorizationServers: ['https://issuer.invalid'] })).toThrow();
    expect(() => createScopedObservationHttpHandler(auth, ['example.invalid'], [], 'https://example.invalid/.well-known/oauth-protected-resource', { resource: 'https://other.invalid/mcp', authorizationServers: ['https://issuer.invalid'] })).toThrow();
    expect(() => createScopedObservationHttpHandler(auth, ['example.invalid'], [], 'https://example.invalid/.well-known/oauth-protected-resource', { resource: 'https://example.invalid/mcp', authorizationServers: ['http://issuer.invalid'] })).toThrow();
  });
});
