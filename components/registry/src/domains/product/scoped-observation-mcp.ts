import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import type { ScopedObservationRuntime } from './scoped-observation-runtime.js';

// Tool definition only: no listener, OAuth flow, caller identity or network
// exposure is created here. A trusted composition must authenticate the actual
// caller, establish its delegation and construct a separately scoped Runtime
// for that caller; never share a privileged Runtime across unrelated callers.
export function createScopedObservationMcp(runtime: ScopedObservationRuntime, root: string, oauthChallenge?: string): McpServer {
  if (!root || root.length > 512) throw new Error('Product root required');
  const server = new McpServer({ name: 'garden-product-observation', version: '0.1.0' });
  server.registerTool('read_product_context', {
    title: 'Read Product context',
    description: 'Read the selected Product node and its immediate children within the participant’s authorised Product scope. Results include their recorded Ledger position.',
    inputSchema: { nodeId: z.string().min(1).max(512).optional().describe('Node to inspect; omit for the authorised Product root.') },
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    ...(oauthChallenge ? { _meta: { securitySchemes: [{ type: 'oauth2', scopes: ['ledger.observe-product:product'] }] } } : {}),
  }, async ({ nodeId }) => {
    const result = await runtime.acquire(nodeId ?? root, new Date(Date.now() + 15 * 60_000));
    if (result.state !== 'fresh') return { isError: true, content: [{ type: 'text', text: result.state === 'unauthenticated' ? 'Authentication required.' : result.state === 'restricted' ? 'Context restricted.' : 'Context unavailable.' }], ...(result.state === 'unauthenticated' && oauthChallenge ? { _meta: { 'mcp/www_authenticate': [oauthChallenge] } } : {}) };
    return { content: [{ type: 'text', text: JSON.stringify(result.value) }] };
  });
  return server;
}
