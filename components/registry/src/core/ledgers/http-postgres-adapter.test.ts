import { describe, expect, it, vi } from 'vitest';
import { productLedgerManifest } from '../../domains/product/manifest.js';
import { HttpPostgresLedgerAdapter } from './http-postgres-adapter.js';

describe('local Ledger service origin', () => {
  it('accepts loopback HTTPS, rejects external and ambiguous origins', () => {
    expect(() => new HttpPostgresLedgerAdapter(productLedgerManifest, 'https://127.0.0.1:1234/', async () => 'fixture')).not.toThrow();
    for (const origin of ['https://example.org', 'https://user@127.0.0.1:1234', 'https://127.0.0.1:1234/path', 'https://127.0.0.1:1234/?x=1']) {
      expect(() => new HttpPostgresLedgerAdapter(productLedgerManifest, origin, async () => 'fixture')).toThrow();
    }
  });
  it('does not follow redirects with participant credentials', async () => {
    const fetcher = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } }));
    try {
      const adapter = new HttpPostgresLedgerAdapter(productLedgerManifest, 'https://127.0.0.1:1234/', async () => 'fixture');
      await adapter.read({ id: 'product:fixture' }, {} as never);
      expect(fetcher).toHaveBeenCalledWith('https://127.0.0.1:1234/v1/ledgers/product/node?id=product%3Afixture', expect.objectContaining({ redirect: 'error' }));
    } finally { fetcher.mockRestore(); }
  });
  it('requires explicit opt-in and HTTPS for remote Ledgers', () => {
    expect(() => new HttpPostgresLedgerAdapter(productLedgerManifest, 'https://garden.example/', async () => 'fixture', { allowRemote: true })).not.toThrow();
    expect(() => new HttpPostgresLedgerAdapter(productLedgerManifest, 'http://garden.example/', async () => 'fixture', { allowRemote: true })).toThrow();
    expect(() => new HttpPostgresLedgerAdapter(productLedgerManifest, 'https://garden.example/', async () => 'fixture')).toThrow();
  });
  it('distinguishes denied access from unavailable services', async () => {
    const fetcher = vi.spyOn(globalThis, 'fetch');
    try {
      const adapter = new HttpPostgresLedgerAdapter(productLedgerManifest, 'https://127.0.0.1:1234/', async () => 'fixture');
      fetcher.mockResolvedValueOnce(new Response('', { status: 403 }));
      expect(await adapter.read({ id: 'product:fixture' }, {} as never)).toMatchObject({ ok: false, error: { code: 'restricted', retryable: false } });
      fetcher.mockResolvedValueOnce(new Response('', { status: 503 }));
      expect(await adapter.read({ id: 'product:fixture' }, {} as never)).toMatchObject({ ok: false, error: { code: 'unavailable', retryable: true } });
    } finally { fetcher.mockRestore(); }
  });
  it('uses request-aware authentication without falling back to Bearer', async () => {
    const legacy = vi.fn(async () => { throw new Error('Bearer downgrade'); });
    const request = vi.fn(async () => new Response('{"ok":true}', { status: 200 }));
    const adapter = new HttpPostgresLedgerAdapter(productLedgerManifest, 'https://127.0.0.1:1234/', legacy, { authenticatedRequest: request });
    expect((await adapter.read({ id: 'product:fixture' }, {} as never)).ok).toBe(true);
    expect(legacy).not.toHaveBeenCalled();
    expect(request).toHaveBeenCalledWith('https://127.0.0.1:1234/v1/ledgers/product/node?id=product%3Afixture', expect.objectContaining({ method: 'GET', redirect: 'error' }));
  });
});
