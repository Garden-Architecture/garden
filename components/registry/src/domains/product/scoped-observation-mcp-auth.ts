import type { IncomingMessage } from 'node:http';
import { ScopedObservationRuntime, type ObservationInterests, type ScopedObservationConfig } from './scoped-observation-runtime.js';
import type { McpCaller } from './scoped-observation-mcp-http.js';

// This optional composition forwards a bearer token only to its configured
// Product observation origin. The target must verify issuer, audience, subject,
// participant binding, current credential, scoped People authority and Trusted
// Connection. A successful preflight proves only those target checks; it does
// not establish that an OAuth subject is genuinely attributable to ChatGPT or
// that a human delegation was validly created. Do not deploy until the issuer,
// caller attribution, resource audience and external transport are reviewed.
export function createObservationBearerAuthenticator(config: ScopedObservationConfig, interestsForParticipant: () => ObservationInterests, fetcher: typeof fetch = fetch) {
  if (typeof interestsForParticipant !== 'function' || typeof fetcher !== 'function') throw new Error('Trusted Runtime composition required');
  return async (request: IncomingMessage): Promise<McpCaller> => {
    const values: string[] = [];
    for (let i = 0; i < request.rawHeaders.length; i += 2) if (request.rawHeaders[i]?.toLowerCase() === 'authorization') values.push(request.rawHeaders[i + 1] ?? '');
    if (values.length !== 1 || values[0]!.length > 16391 || !/^Bearer [A-Za-z0-9._~+\/-]+={0,2}$/.test(values[0]!)) return { state: 'unauthenticated' };
    const authorization = values[0]!;
    const runtime = new ScopedObservationRuntime(config, interestsForParticipant(), async (url, init) => {
      const headers = new Headers(init.headers);
      headers.set('Authorization', authorization);
      return fetcher(url, { ...init, headers, redirect: 'error' });
    });
    const result = await runtime.acquire(config.product, new Date(Date.now() + 60_000));
    if (result.state !== 'fresh') return { state: result.state };
    return { state: 'authenticated', runtime, productRoot: config.product };
  };
}
