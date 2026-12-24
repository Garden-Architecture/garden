import type { IncomingMessage, ServerResponse } from 'node:http';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import type { ScopedObservationRuntime } from './scoped-observation-runtime.js';
import { createScopedObservationMcp } from './scoped-observation-mcp.js';

export type McpCaller = { state: 'authenticated'; runtime: ScopedObservationRuntime; productRoot: string } | { state: 'unauthenticated' | 'restricted' | 'unavailable' };
export type ProtectedResource = { resource: string; authorizationServers: readonly string[] };

// No listener or authentication implementation is supplied here. Composition
// must verify each caller and its delegation, then bind a separate Runtime to
// that exact caller; an OAuth scope or the ability to call this handler is not
// Garden authority. This bounded transport permits only POST and never exposes
// a Plan, Apply or Material-write tool.
export function createScopedObservationHttpHandler(authenticate: (request: IncomingMessage) => Promise<McpCaller>, allowedHosts: readonly string[], allowedOrigins: readonly string[] = [], oauthResourceMetadata?: string, protectedResource?: ProtectedResource) {
  if (typeof authenticate !== 'function' || !allowedHosts.length || allowedHosts.some((h) => !h || /[\r\n]/.test(h)) || allowedOrigins.some((o) => !o || /[\r\n]/.test(o))) throw new Error('Authenticated transport and host allowlist required');
  let challenge: string | undefined;
  if (oauthResourceMetadata !== undefined) {
    const metadata = new URL(oauthResourceMetadata);
    if (metadata.protocol !== 'https:' || !metadata.host || metadata.username || metadata.password || metadata.search || metadata.hash || metadata.href.length > 2048) throw new Error('HTTPS OAuth metadata URL required');
    challenge = `Bearer resource_metadata="${metadata.href}", scope="ledger.observe-product:product", error="invalid_token", error_description="Authentication required"`;
  }
  let discovery: { path: string; body: string } | undefined;
  if (protectedResource !== undefined) {
    if (!oauthResourceMetadata || protectedResource.authorizationServers.length === 0) throw new Error('Protected resource metadata and authorization server required');
    const metadata = new URL(oauthResourceMetadata), resource = new URL(protectedResource.resource);
    if (resource.protocol !== 'https:' || resource.pathname !== '/mcp' || resource.username || resource.password || resource.search || resource.hash || resource.origin !== metadata.origin || metadata.pathname !== '/.well-known/oauth-protected-resource') throw new Error('Canonical HTTPS resource required');
    const issuers = protectedResource.authorizationServers.map((value) => {
      const issuer = new URL(value);
      if (issuer.protocol !== 'https:' || issuer.username || issuer.password || issuer.search || issuer.hash) throw new Error('HTTPS authorization server required');
      return value;
    });
    discovery = { path: metadata.pathname, body: JSON.stringify({ resource: resource.href, authorization_servers: issuers, scopes_supported: ['ledger.observe-product:product'] }) };
  }
  return async (request: IncomingMessage, response: ServerResponse): Promise<void> => {
    response.setHeader('Cache-Control', 'no-store');
    const host = request.headers.host;
    const origin = request.headers.origin;
    if (!host || !allowedHosts.includes(host) || (origin !== undefined && !allowedOrigins.includes(origin))) { response.writeHead(403).end(); return; }
    if (discovery && request.method === 'GET' && request.url === discovery.path) { response.setHeader('Content-Type', 'application/json'); response.writeHead(200).end(discovery.body); return; }
    if (request.method !== 'POST' || request.url !== '/mcp') { response.writeHead(404).end(); return; }
    let caller: McpCaller;
    try { caller = await authenticate(request); } catch { response.writeHead(503).end(); return; }
    if (caller.state !== 'authenticated') {
      if (caller.state === 'unauthenticated' && challenge) response.setHeader('WWW-Authenticate', challenge);
      response.writeHead(caller.state === 'unauthenticated' ? 401 : caller.state === 'restricted' ? 403 : 503).end(); return;
    }
    let size = 0;
    const chunks: Buffer[] = [];
    try {
      for await (const chunk of request) {
        const part = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        size += part.length;
        if (size > 65536) { response.writeHead(413).end(); return; }
        chunks.push(part);
      }
      const body: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      const server = createScopedObservationMcp(caller.runtime, caller.productRoot, challenge);
      const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true, enableDnsRebindingProtection: true, allowedHosts: [...allowedHosts], allowedOrigins: [...allowedOrigins] });
      response.on('close', () => { void transport.close(); void server.close(); });
      await server.connect(transport);
      await transport.handleRequest(request, response, body);
    } catch {
      if (!response.headersSent) response.writeHead(400).end();
    }
  };
}
