import { lstat, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, it } from 'vitest';
import type { DomainLedgerRegistry } from '../ledgers/registry.js';
import { ComposedWork } from './composed-work.js';
import { LocalInterests } from './interests.js';

it('recalculates derived context on release or restriction while retaining provisional work', async () => {
  const directory = await mkdtemp(join(await realpath(tmpdir()), 'garden-derived-context-'));
  const marker = join(directory, '.garden-session-marker');
  await writeFile(marker, 'derived-context-test', { flag: 'wx' });
  try {
    let restricted = false;
    const actions: string[] = [];
    const registry = { async route(ledger: string, action: string, request: { id: string }) {
      actions.push(action);
      if (action !== 'read') throw new Error('Unexpected authoritative mutation');
      if (ledger === 'organisation' && restricted) return { ok: false, error: { code: 'restricted' } };
      return { ok: true, value: { authority: { tenant: 'tenant', ledger }, position: ledger === 'product' ? 4 : 8, node: { node_id: request.id, title: ledger === 'product' ? 'Product' : 'Organisation' } } };
    } } as unknown as DomainLedgerRegistry;
    const context = { actorId: 'participant', tenantId: 'tenant', namespaceId: 'product', correlationId: 'test', capabilities: [] };
    const interests = new LocalInterests(directory, context.actorId);
    const interest = (id: string, ledger: string, root: string) => ({ id, tenant: 'tenant', ledger, root, relationship: 'contains', purpose: 'development', reason: 'explicit', expiresAt: '2099-01-01T00:00:00.000Z' });
    await interests.put(interest('product-one', 'product', 'product:one'));
    await interests.put(interest('product-two', 'product', 'product:one'));
    await interests.put(interest('organisation', 'organisation', 'goal:one'));
    const runtime = new ComposedWork(directory, context.actorId, registry, context, interests);
    expect((await runtime.refresh(new Date())).derived.value).toContain('Organisation');
    const edit = await runtime.propose('product', 'product:one', 'title', 'Provisional title');
    expect(edit.state).toBe('provisional');
    await interests.release('product-one');
    expect((await runtime.refresh(new Date())).derived.value).toContain('Product');
    restricted = true;
    const withheld = await runtime.refresh(new Date());
    expect(withheld.derived.value).toBe('Product');
    expect(withheld.edits).toHaveLength(1);
    expect(Object.values(withheld.views).some(v => v.state === 'restricted' && !v.source)).toBe(true);
    await interests.release('product-two');
    const released = await runtime.refresh(new Date());
    expect(released.derived.value).toBe('');
    expect(released.edits).toHaveLength(1);
    expect(actions.every(action => action === 'read')).toBe(true);
  } finally {
    const info = await lstat(directory);
    if (!info.isDirectory() || info.isSymbolicLink() || info.uid !== process.getuid?.() || await realpath(directory) !== directory || await readFile(marker, 'utf8') !== 'derived-context-test') throw new Error('Unsafe test cleanup');
    await rm(directory, { recursive: true });
  }
});
