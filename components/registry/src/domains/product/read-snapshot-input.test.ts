import { Readable } from 'node:stream';
import { describe, expect, it } from 'vitest';
import { readSnapshotInput } from './read-snapshot-input.js';

describe('snapshot input', () => {
  it('preserves UTF-8 characters split across stream chunks', async () => {
    const original = JSON.stringify({ text: 'Garden — Māori 🌱' });
    const bytes = Buffer.from(original);
    const chunks = Array.from(bytes, (_, i) => bytes.subarray(i, i + 1));
    expect(await readSnapshotInput(Readable.from(chunks))).toBe(original);
  });

  it('rejects input exceeding the byte limit', async () => {
    await expect(readSnapshotInput(Readable.from([Buffer.alloc(8 * 1024 * 1024 + 1)])))
      .rejects.toThrow('Snapshot input too large');
  });
});
