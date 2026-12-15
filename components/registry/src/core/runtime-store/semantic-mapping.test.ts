import { lstat, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, it } from 'vitest';
import type { DomainLedgerRegistry } from '../ledgers/registry.js';
import { productDescriptionMapping } from '../../domains/product/description-mapping.js';
import { ComposedWork } from './composed-work.js';
import { LocalInterests } from './interests.js';
import { nodeTitleMapping } from './semantic-mapping.js';

it('uses a domain mapping without changing the tracker and refuses a missing mapping version', async () => {
  const directory = await mkdtemp(join(await realpath(tmpdir()), 'garden-mapping-'));
  const marker = join(directory, '.garden-session-marker');
  await writeFile(marker, 'semantic-mapping-test', { flag: 'wx' });
  try {
    const node = { node_id: 'product:one', title: 'Existing', meta: { ledger_id: 'product', resource_type: 'product', data: { description: 'Before', purpose: 'Purpose' } } };
    const planned: unknown[] = [];
    const registry = { async route(_ledger: string, action: string, request: unknown) {
      if (action === 'read') return { ok: true, value: { authority: { tenant: 'tenant', ledger: 'product' }, position: 1, node } };
      if (action === 'plan') { planned.push(request); return { ok: true, value: { id: 'plan:test', hash: 'hash:test', asof_seq: 1 } }; }
      throw new Error('Unexpected action');
    } } as unknown as DomainLedgerRegistry;
    const context = { actorId: 'participant', tenantId: 'tenant', namespaceId: 'product', correlationId: 'test', capabilities: [] };
    const interests = new LocalInterests(directory, context.actorId);
    await interests.put({ id: 'one', tenant: 'tenant', ledger: 'product', root: 'product:one', relationship: 'contains', purpose: 'development', reason: 'explicit', expiresAt: '2099-01-01T00:00:00.000Z' });
    const runtime = new ComposedWork(directory, context.actorId, registry, context, interests, [nodeTitleMapping, productDescriptionMapping]);
    await runtime.refresh(new Date('2030-01-01T00:00:00.000Z'));
    const first = await runtime.propose('product', node.node_id, 'description', 'After');
    const second = await runtime.propose('product', node.node_id, 'description', 'Other');
    if (!('id' in first) || typeof first.id !== 'string' || !('id' in second) || typeof second.id !== 'string') throw new Error('Draft unavailable');
    const withoutMapping = new ComposedWork(directory, context.actorId, registry, context, interests, [nodeTitleMapping]);
    expect(await withoutMapping.plan(first.id)).toMatchObject({ state: 'interpretation-required' });
    expect(planned).toHaveLength(0);
    expect(await runtime.plan(second.id)).toMatchObject({ state: 'planned' });
    expect(planned).toMatchObject([{ intents: [{ kind: 'AmendNode', payload: { node_id: node.node_id, title: 'Existing', meta: { data: { description: 'Other', purpose: 'Purpose' } } } }] }]);
  } finally {
    const info = await lstat(directory);
    if (!info.isDirectory() || info.isSymbolicLink() || info.uid !== process.getuid?.() || await realpath(directory) !== directory || await readFile(marker, 'utf8') !== 'semantic-mapping-test') throw new Error('Unsafe test cleanup');
    await rm(directory, { recursive: true });
  }
});
