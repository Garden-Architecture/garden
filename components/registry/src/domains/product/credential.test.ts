import { describe, expect, it, vi } from 'vitest';
import { credentialProvider } from './credential.js';

describe('participant credential selection', () => {
  it('supports a supplied token and rejects ambiguous or partial key configuration', async () => {
    await expect(credentialProvider({ GARDEN_PARTICIPANT_TOKEN: 'fixture' })()).resolves.toBe('fixture');
    expect(() => credentialProvider({ GARDEN_PARTICIPANT_TOKEN: 'fixture', GARDEN_PARTICIPANT_KEY: '/tmp/key' })).toThrow();
    expect(() => credentialProvider({ GARDEN_PARTICIPANT_PROOF_COMMAND: 'relative', GARDEN_PARTICIPANT_KEY: '/tmp/key', GARDEN_PARTICIPANT_BINDING: '/tmp/binding' })).toThrow();
    expect(() => credentialProvider({})).toThrow();
  });
  it('does not accept malformed helper output', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ challenge: 'a'.repeat(43) }), { status: 200 })));
    try {
      const provider = credentialProvider({ GARDEN_PARTICIPANT_PROOF_COMMAND: '/bin/echo', GARDEN_PARTICIPANT_KEY: '/tmp/key', GARDEN_PARTICIPANT_BINDING: '/tmp/binding' }, 'https://127.0.0.1:1234');
      await expect(provider()).rejects.toThrow('Participant proof unavailable');
    } finally { vi.unstubAllGlobals(); }
  });
});
