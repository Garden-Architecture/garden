import { z } from 'zod';
import type { DomainLedgerManifest } from '../extensions/manifest.js';
import type { DomainLedgerAdapter, LedgerOperationContext, LedgerResult, LedgerStructuredError } from './contract.js';

export interface LedgerOriginOptions {
  // Remote origins are opt-in and require verified HTTPS. An unset value keeps
  // the historical loopback-only boundary.
  allowRemote?: boolean;
  // Trusted composition may supply a request-aware, sender-constrained client.
  authenticatedRequest?: (url: string, init: RequestInit) => Promise<Response>;
  connection?: { id: string; purpose: string };
}

const loopbackHosts = new Set(['127.0.0.1', 'localhost', '[::1]']);

class LedgerRequestError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
    this.name = 'LedgerRequestError';
  }
}

// A v1 service bridge. The credential provider is trusted composition, never a
// token embedded in the manifest, operation context, or an untrusted client.
export class HttpPostgresLedgerAdapter implements DomainLedgerAdapter {
  readonly contractVersion = '1' as const;
  constructor(readonly manifest: DomainLedgerManifest, private readonly base: string, private readonly credential: () => Promise<string>, private readonly options: LedgerOriginOptions = {}) {
    const u = new URL(base);
    const loopback = loopbackHosts.has(u.hostname);
    const supported = loopback || (this.options.allowRemote === true && u.protocol === 'https:');
    if (!supported || !['http:', 'https:'].includes(u.protocol) || u.username || u.password || u.pathname !== '/' || u.search || u.hash) throw new Error('Ledger service origin is not permitted');
    if (options.connection && (!/^[\x21-\x7e]{1,200}$/.test(options.connection.id) || !/^[\x20-\x7e]{1,256}$/.test(options.connection.purpose))) throw new Error('Invalid connection reference');
    this.base = u.origin;
  }
  private async request(path: string, method: string, body?: BodyInit, contentType?: string, timeout = 5000): Promise<Response> {
    const url = `${this.base}/v1/ledgers/${encodeURIComponent(this.manifest.ledgerId)}/${path}`;
    const headers: Record<string, string> = contentType ? { 'content-type': contentType } : {};
    if (this.options.connection) { headers['garden-connection'] = this.options.connection.id; headers['garden-connection-purpose'] = this.options.connection.purpose; }
    const init: RequestInit = { method, redirect: 'error', headers, body, signal: AbortSignal.timeout(timeout) };
    if (this.options.authenticatedRequest) return this.options.authenticatedRequest(url, init);
    headers.authorization = `Bearer ${await this.credential()}`;
    return fetch(url, init);
  }
  private async call(path: string, method: string, body?: unknown): Promise<unknown> {
    const response = await this.request(path, method, body === undefined ? undefined : JSON.stringify(body), body === undefined ? undefined : 'application/json');
    if (!response.ok) throw new LedgerRequestError(response.status, `Ledger request rejected (${response.status})`);
    return response.json();
  }
  private async run(work: () => Promise<unknown>): Promise<LedgerResult<unknown>> {
    try { return { ok: true, value: await work() }; }
    catch (error) {
      const denied = error instanceof LedgerRequestError && (error.status === 401 || error.status === 403);
      const conflict = error instanceof LedgerRequestError && error.status === 409;
      const code: LedgerStructuredError['code'] = denied ? 'restricted' : conflict ? 'conflict' : 'unavailable';
      return { ok: false, error: { code, message: denied ? 'Ledger access denied' : conflict ? 'Ledger position changed' : 'Ledger request unavailable', ledgerId: this.manifest.ledgerId, retryable: !denied } };
    }
  }
  async plan(input: unknown, _context: LedgerOperationContext): Promise<LedgerResult<unknown>> {
    return this.run(async () => { const request = z.object({ intents: z.array(z.object({ kind: z.string().min(1), payload: z.record(z.string(), z.unknown()) }).strict()).min(1), expected_position: z.number().int().nonnegative().safe().optional() }).strict().parse(input); return this.call('plan', 'POST', request); });
  }
  async apply(input: unknown, _context: LedgerOperationContext): Promise<LedgerResult<unknown>> {
    return this.run(async () => { const request = z.object({ plan_id: z.string().min(1), plan_hash: z.string().min(1), approval_id: z.string().min(1) }).strict().parse(input); return this.call('apply', 'POST', request); });
  }
  async read(input: unknown, _context: LedgerOperationContext): Promise<LedgerResult<unknown>> {
    return this.run(async () => {
      // Positions are decimal strings because ContextRequest query values are strings.
      const position = z.string().regex(/^(0|[1-9][0-9]*)$/).refine((value) => Number.isSafeInteger(Number(value))).optional();
      const text = z.string().min(1).max(512);
      const records = z.object({kind:text, direction:z.enum(['from','to']).optional(), endpoint:z.object({tenant:text,ledger:text,id:text}).strict().optional(), authority:text, purpose:text, limit:z.number().int().min(1).max(500).optional(), after:text.optional(), position:z.number().int().nonnegative().safe().optional(), summary:z.boolean().optional()}).strict();
      const request = z.union([z.object({ id: z.string().min(1), position }).strict(), z.object({ from: z.string().min(1), position }).strict(), z.object({ materialsFor: z.string().min(1), position }).strict(), z.object({records}).strict()]).parse(input);
      if ('records' in request) return this.call('context-records', 'POST', request.records);
      const suffix = request.position === undefined ? '' : `&position=${request.position}`;
      if ('id' in request) return this.call(`node?id=${encodeURIComponent(request.id)}${suffix}`, 'GET');
      if ('from' in request) return this.call(`relationships?from=${encodeURIComponent(request.from)}${suffix}`, 'GET');
      return this.call(`materials?node=${encodeURIComponent(request.materialsFor)}${suffix}`, 'GET');
    });
  }
  async history(input: unknown, _context: LedgerOperationContext): Promise<LedgerResult<unknown>> {
    return this.run(async () => { const request = z.object({ plan_id: z.string().min(1) }).strict().parse(input); return this.call(`operation?plan_id=${encodeURIComponent(request.plan_id)}`, 'GET'); });
  }
  // Experimental shallow navigation; authorization remains server-side.
  async contextNavigation(input: unknown): Promise<LedgerResult<unknown>> {
    return this.run(async () => this.call('context-navigation', 'POST', input));
  }
  // Reauthorised selection of records or qualified relationship endpoints.
  // A continuation is tied to the position returned by the previous page.
  async contextRecords(input: unknown): Promise<LedgerResult<unknown>> {
    return this.run(async () => this.call('context-records', 'POST', input));
  }
  // Experimental contextual graph snapshot/patch binding.
  async contextHistory(input: unknown): Promise<LedgerResult<unknown>> {
    return this.run(async () => this.call('context-history', 'POST', input));
  }
  // Experimental selected-Node snapshot and bounded history; not a general
  // history or subscription contract. The server rechecks disclosure access.
  async nodeHistory(input: unknown): Promise<LedgerResult<unknown>> {
    return this.run(async () => this.call('node-history', 'POST', input));
  }
  // Optional experimental Product endpoint; the service authenticates the
  // participant and evaluates its independent reconciliation authority.
  async planOutcome(input: unknown): Promise<LedgerResult<unknown>> {
    return this.run(async () => this.call('plan-outcome', 'POST', input));
  }
  async auditIdentities(input: unknown): Promise<LedgerResult<unknown>> {
    return this.run(async () => {
      const request = z.object({ candidates: z.array(z.object({ kind: z.enum(['node', 'link', 'material']), id: z.string().min(1).max(512) }).strict()).min(1).max(512) }).strict().parse(input);
      return this.call('identity-audit', 'POST', request);
    });
  }
  async stageMaterial(bytes: Buffer): Promise<LedgerResult<unknown>> {
    return this.run(async () => {
      if (bytes.length > 8 * 1024 * 1024) throw new Error('Material too large');
      const response = await this.request('material-stage', 'POST', Uint8Array.from(bytes).buffer, 'application/octet-stream', 10000);
      if (!response.ok) throw new LedgerRequestError(response.status, 'Material staging unavailable or denied');
      return z.object({ contentRef: z.string().min(1), hash: z.string().min(1), byteSize: z.number().int().nonnegative().safe() }).strict().parse(await response.json());
    });
  }
  async materialContent(id: string): Promise<LedgerResult<unknown>> {
    return this.run(async () => {
      const response = await this.request(`material-content?id=${encodeURIComponent(id)}`, 'GET', undefined, undefined, 10000);
      if (!response.ok) throw new LedgerRequestError(response.status, 'Material unavailable or denied');
      return Buffer.from(await response.arrayBuffer());
    });
  }
  async health(): Promise<{ ok: boolean }> { return { ok: false }; } // No unauthenticated health contract yet.
}
