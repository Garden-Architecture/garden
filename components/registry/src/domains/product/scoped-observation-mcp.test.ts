import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { describe, expect, it, vi } from 'vitest';
import { ScopedObservationRuntime } from './scoped-observation-runtime.js';
import { createScopedObservationMcp } from './scoped-observation-mcp.js';

describe('scoped observation MCP tool', () => {
  it('exposes a read-only tool and preserves restricted responses', async () => {
    const interests = { put: vi.fn().mockResolvedValue(undefined), release: vi.fn().mockResolvedValue(undefined) };
    const request = vi.fn().mockResolvedValue(new Response('', { status: 403 }));
    const runtime = new ScopedObservationRuntime({ tenant: 't', product: 'p', participant: 's', purpose: 'review', authority: 'g', expectedPolicy:'garden.product.observe.v1', connection: 'c', origin: 'http://127.0.0.1:1234' }, interests, request);
    const server = createScopedObservationMcp(runtime, 'p');
    const client = new Client({ name: 'test', version: '1' });
    const [serverTransport, clientTransport] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
    try {
      const tools = await client.listTools();
      expect(tools.tools.map((tool) => tool.name)).toEqual(['read_product_context']);
      expect(tools.tools[0]?.annotations?.readOnlyHint).toBe(true);
      const result = await client.callTool({ name: 'read_product_context', arguments: {} });
      expect(result.isError).toBe(true);
      expect(result.content).toEqual([{ type: 'text', text: 'Context restricted.' }]);
    } finally { await client.close(); await server.close(); }
  });
});
