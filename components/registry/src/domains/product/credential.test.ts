import { randomUUID } from 'node:crypto';
import { chmod, lstat, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { credentialProvider } from './credential.js';

let dir: string;
let marker: string;
beforeEach(async () => {
  marker = randomUUID();
  dir = await mkdtemp(join(await realpath(tmpdir()), 'garden-credential-test-'));
  await writeFile(join(dir, '.garden-session-marker'), marker);
});
afterEach(async () => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  delete process.env.RECORD_PROOF_ARGS;
  const info = await lstat(dir);
  if (await realpath(dir) !== dir || info.isSymbolicLink() || (typeof process.getuid === 'function' && info.uid !== process.getuid()) || await readFile(join(dir, '.garden-session-marker'), 'utf8') !== marker) throw new Error('Unsafe test cleanup');
  await rm(dir, { recursive: true });
});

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
  it('passes the selected scoped observation target to the participant-key helper', async () => {
    const helper = join(dir, 'proof-helper.mjs');
    const recorded = join(dir, 'args.json');
    await writeFile(helper, `#!/usr/bin/env node\nimport { writeFileSync } from 'node:fs';\nwriteFileSync(process.env.RECORD_PROOF_ARGS, JSON.stringify(process.argv.slice(2)));\nprocess.stdout.write('header.signature\\n');\n`, { mode: 0o700 });
    await chmod(helper, 0o700);
    process.env.RECORD_PROOF_ARGS = recorded;
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ challenge: 'a'.repeat(43) }), { status: 200 })));
    for (const target of ['organisation', 'decision'] as const) {
      const provider = credentialProvider({ GARDEN_PARTICIPANT_PROOF_COMMAND: helper, GARDEN_PARTICIPANT_KEY: '/tmp/key', GARDEN_PARTICIPANT_BINDING: '/tmp/binding' }, 'https://127.0.0.1:1234', target);
      await expect(provider()).resolves.toBe('header.signature');
      expect(JSON.parse(await readFile(recorded, 'utf8'))).toEqual(['proof', '/tmp/key', '/tmp/binding', 'a'.repeat(43), target]);
    }
    expect(() => credentialProvider({ GARDEN_PARTICIPANT_TOKEN: 'fixture' }, 'https://127.0.0.1:1234', 'product')).toThrow('Scoped participant key credential required');
    expect(() => credentialProvider({ GARDEN_PARTICIPANT_TOKEN: 'fixture' }, 'https://127.0.0.1:1234', 'decision')).toThrow('Scoped participant key credential required');
    expect(() => credentialProvider({}, 'https://127.0.0.1:1234', 'other' as never)).toThrow('Unsupported participant proof target');
  });
});
