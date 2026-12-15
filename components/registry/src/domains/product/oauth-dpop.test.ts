import { mkdtemp, lstat, readFile, realpath, rm, symlink, writeFile, chmod } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createDPoPKey, OAuthDPoPClient } from './oauth-dpop.js';

let dir: string;
beforeEach(async () => { dir = await mkdtemp(join(await realpath(tmpdir()), 'garden-oauth-client-test-')); await writeFile(join(dir, '.garden-session-marker'), 'oauth-dpop-test'); });
afterEach(async () => {
  vi.restoreAllMocks();
  const info = await lstat(dir);
  if (await realpath(dir) !== dir || info.isSymbolicLink() || (typeof process.getuid === 'function' && info.uid !== process.getuid()) || await readFile(join(dir, '.garden-session-marker'), 'utf8') !== 'oauth-dpop-test') throw new Error('Unsafe test cleanup');
  await rm(dir, { recursive: true });
});
const json = (value: unknown, status = 200, headers: Record<string, string> = {}) => new Response(JSON.stringify(value), { status, headers: { 'content-type': 'application/json', ...headers } });

describe('OAuth DPoP participant client', () => {
  it('uses fresh request proofs, handles a nonce once and reloads rotated client secrets', async () => {
    const key = join(dir, 'key.pem'); const secret = join(dir, 'secret');
    await createDPoPKey(key); await writeFile(secret, 'first-secret', { mode: 0o600 });
    const tokens: string[] = []; const tokenProofs: string[] = []; const proofs: string[] = []; let calls = 0; let misleadingChallenge = false;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input); const headers = new Headers(init?.headers);
      if (url.includes('.well-known/')) return json({ issuer: 'http://127.0.0.1:38999', token_endpoint: 'http://127.0.0.1:38999/token' });
      if (url.endsWith('/token')) {
        tokens.push(headers.get('authorization') ?? ''); tokenProofs.push(headers.get('dpop') ?? '');
        if (tokens.length === 1) return json({ error: 'use_dpop_nonce' }, 400, { 'dpop-nonce': 'issuer-nonce' });
        return json({ access_token: 'synthetic-token', token_type: 'DPoP', expires_in: 1 });
      }
      expect(init?.redirect).toBe('manual');
      proofs.push(headers.get('dpop') ?? ''); expect(headers.get('authorization')).toBe('DPoP synthetic-token');
      calls++;
      if (misleadingChallenge) return json({ ok: true }, 200, { 'www-authenticate': 'DPoP error="use_dpop_nonce"', 'dpop-nonce': 'synthetic-nonce' });
      if (calls === 1) return json({ error: 'use_dpop_nonce' }, 401, { 'www-authenticate': 'DPoP error="use_dpop_nonce"', 'dpop-nonce': 'synthetic-nonce' });
      return json({ ok: true });
    });
    const client = await OAuthDPoPClient.create({ issuer: 'http://127.0.0.1:38999', clientId: 'client', clientSecretFile: secret, keyFile: key, scope: 'ledger.plan', allowSyntheticLoopback: true });
    expect((await client.request('http://127.0.0.1:38998/plan?query=1', { method: 'POST', body: '{}' })).ok).toBe(true);
    expect(proofs).toHaveLength(2);
    const first = JSON.parse(Buffer.from(proofs[0]!.split('.')[1]!, 'base64url').toString());
    const second = JSON.parse(Buffer.from(proofs[1]!.split('.')[1]!, 'base64url').toString());
    expect(first.jti).not.toBe(second.jti); expect(second.nonce).toBe('synthetic-nonce'); expect(second.htu).toBe('http://127.0.0.1:38998/plan'); expect(second.ath).toBeTruthy();
    const firstTokenProof = JSON.parse(Buffer.from(tokenProofs[0]!.split('.')[1]!, 'base64url').toString());
    const secondTokenProof = JSON.parse(Buffer.from(tokenProofs[1]!.split('.')[1]!, 'base64url').toString());
    expect(firstTokenProof.jti).not.toBe(secondTokenProof.jti); expect(secondTokenProof.nonce).toBe('issuer-nonce');
    await writeFile(secret, 'second-secret', { mode: 0o600 });
    expect((await client.request('http://127.0.0.1:38998/plan', { method: 'GET' })).ok).toBe(true);
    expect(tokens).toHaveLength(3); expect(tokens[1]).not.toBe(tokens[2]);
    misleadingChallenge = true;
    const callsBefore = calls;
    await expect(client.request('http://127.0.0.1:38998/plan', { method: 'POST', body: '{}' })).rejects.toThrow('request failed');
    expect(calls).toBe(callsBefore + 1);
  });
  it('rejects a Bearer token instead of silently downgrading', async () => {
    const key = join(dir, 'key.pem'); const secret = join(dir, 'secret');
    await createDPoPKey(key); await writeFile(secret, 'synthetic', { mode: 0o600 });
    const fetcher = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('.well-known/')) return json({ issuer: 'http://127.0.0.1:38999', token_endpoint: 'http://127.0.0.1:38999/token' });
      if (url.endsWith('/token')) return json({ access_token: 'synthetic-token', token_type: 'Bearer', expires_in: 60 });
      throw new Error('unexpected resource request');
    });
    const client = await OAuthDPoPClient.create({ issuer: 'http://127.0.0.1:38999', clientId: 'client', clientSecretFile: secret, keyFile: key, scope: 'ledger.plan', allowSyntheticLoopback: true });
    await expect(client.request('http://127.0.0.1:38998/plan', { method: 'POST', body: '{}' })).rejects.toThrow('token acquisition failed');
    expect(fetcher).toHaveBeenCalledTimes(2);
  });
  it('waits for a slightly future token validity without trusting it as authority', async () => {
    const key = join(dir, 'key.pem'); const secret = join(dir, 'secret');
    await createDPoPKey(key); await writeFile(secret, 'synthetic', { mode: 0o600 });
    const validAt = Date.now() + 150;
    const token = `header.${Buffer.from(JSON.stringify({ nbf: validAt / 1000 })).toString('base64url')}.signature`;
    let sentAt = 0;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('.well-known/')) return json({ issuer: 'http://127.0.0.1:38999', token_endpoint: 'http://127.0.0.1:38999/token' });
      if (url.endsWith('/token')) return json({ access_token: token, token_type: 'DPoP', expires_in: 60 });
      sentAt = Date.now(); return json({ ok: true });
    });
    const client = await OAuthDPoPClient.create({ issuer: 'http://127.0.0.1:38999', clientId: 'client', clientSecretFile: secret, keyFile: key, scope: 'ledger.plan', allowSyntheticLoopback: true });
    expect((await client.request('http://127.0.0.1:38998/plan', { method: 'POST', body: '{}' })).ok).toBe(true);
    expect(sentAt).toBeGreaterThanOrEqual(validAt);
  });
  it('rejects an already expired JWT before making a Ledger request', async () => {
    const key = join(dir, 'key.pem'); const secret = join(dir, 'secret');
    await createDPoPKey(key); await writeFile(secret, 'synthetic', { mode: 0o600 });
    const token = `header.${Buffer.from(JSON.stringify({ exp: (Date.now() - 1000) / 1000 })).toString('base64url')}.signature`;
    const fetcher = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('.well-known/')) return json({ issuer: 'http://127.0.0.1:38999', token_endpoint: 'http://127.0.0.1:38999/token' });
      if (url.endsWith('/token')) return json({ access_token: token, token_type: 'DPoP', expires_in: 60 });
      throw new Error('unexpected resource request');
    });
    const client = await OAuthDPoPClient.create({ issuer: 'http://127.0.0.1:38999', clientId: 'client', clientSecretFile: secret, keyFile: key, scope: 'ledger.plan', allowSyntheticLoopback: true });
    await expect(client.request('http://127.0.0.1:38998/plan', { method: 'POST', body: '{}' })).rejects.toThrow('token acquisition failed');
    expect(fetcher).toHaveBeenCalledTimes(2);
  });
  it('rejects insecure remote issuers, shared keys, symlinks and overwrites', async () => {
    const key = join(dir, 'key.pem'); const secret = join(dir, 'secret');
    await createDPoPKey(key); await expect(createDPoPKey(key)).rejects.toThrow();
    await writeFile(secret, 'synthetic', { mode: 0o600 });
    const config = { issuer: 'http://example.org', clientId: 'client', clientSecretFile: secret, keyFile: key, scope: 'read' };
    await expect(OAuthDPoPClient.create(config)).rejects.toThrow('HTTPS');
    await expect(OAuthDPoPClient.create({ ...config, issuer: 'http://127.0.0.1:38999' })).rejects.toThrow('explicitly enabled');
    await chmod(key, 0o644);
    await expect(OAuthDPoPClient.create({ ...config, issuer: 'http://127.0.0.1:38999', allowSyntheticLoopback: true })).rejects.toThrow('not private');
    const link = join(dir, 'link.pem'); await symlink(key, link);
    await expect(OAuthDPoPClient.create({ ...config, issuer: 'http://127.0.0.1:38999', allowSyntheticLoopback: true, keyFile: link })).rejects.toThrow();
  });
});
