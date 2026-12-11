import { mkdtemp, lstat, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { LedgerOperationError, type LedgerOperationContext } from '../../core/ledgers/contract.js';
import type { DomainLedgerRegistry } from '../../core/ledgers/registry.js';
import { ParticipantRuntime } from './participant-runtime.js';
import { WorkItemDrafts } from './work-item-draft.js';
import { exportProductTree } from './export-tree.js';

vi.mock('./export-tree.js', () => ({ exportProductTree: vi.fn() }));
const context: LedgerOperationContext = { actorId: 'person:one', tenantId: 'tenant', namespaceId: 'namespace', correlationId: 'test', capabilities: [] };
const tree = { position: 7, snapshot: { productTree: { standardVersion: '0.1' as const, product: { type: 'Product' as const, id: 'product:test', name: 'Test', description: 'Description', purpose: 'Purpose' } } }, versionReferences: [], recordedSelections: [] };
let directory: string;
let marker: string;
const instance = (actor = context.actorId) => new ParticipantRuntime({} as DomainLedgerRegistry, { ...context, actorId: actor }, 'product:test', undefined, directory);

beforeEach(async () => {
  marker = randomUUID();
  directory = await mkdtemp(join(await realpath(tmpdir()), 'garden-participant-test-'));
  await writeFile(join(directory, '.garden-session-marker'), marker);
  vi.mocked(exportProductTree).mockReset();
});
afterEach(async () => {
  const info = await lstat(directory);
  if (await realpath(directory) !== directory || info.isSymbolicLink() || (typeof process.getuid === 'function' && info.uid !== process.getuid()) || await readFile(join(directory, '.garden-session-marker'), 'utf8') !== marker) throw new Error('Unsafe test cleanup');
  await rm(directory, { recursive: true });
});

describe('participant working context', () => {
  it('distinguishes fresh, stale, unavailable and restricted without cross-participant disclosure', async () => {
    const runtime = instance();
    vi.mocked(exportProductTree).mockResolvedValueOnce(tree);
    expect((await runtime.refresh()).source.state).toBe('fresh');
    const loaded = await instance().cached();
    expect(loaded?.source.state).toBe('stale');
    expect(loaded?.context?.tree.position).toBe(7);
    expect(await instance('person:other').cached()).toBeUndefined();
    vi.mocked(exportProductTree).mockRejectedValueOnce(new Error('offline'));
    expect((await runtime.refresh()).source.state).toBe('stale');
    vi.mocked(exportProductTree).mockRejectedValueOnce(new LedgerOperationError('restricted', 'denied'));
    const denied = await runtime.refresh();
    expect(denied.source.state).toBe('restricted');
    expect(denied.context).toBeNull();
    expect((await instance().cached())?.context).toBeNull();
    vi.mocked(exportProductTree).mockRejectedValueOnce(new Error('offline'));
    const offlineAfterDenial = await runtime.refresh();
    expect(offlineAfterDenial.source.state).toBe('restricted');
    expect(offlineAfterDenial.context).toBeNull();
    vi.mocked(exportProductTree).mockResolvedValueOnce(tree);
    const reauthorized = await runtime.refresh();
    expect(reauthorized.source.state).toBe('fresh');
    expect(reauthorized.context?.tree.position).toBe(7);
  });
  it('reports unavailable without a retained working set', async () => {
    vi.mocked(exportProductTree).mockRejectedValueOnce(new Error('offline'));
    const result = await instance().refresh();
    expect(result.source.state).toBe('unavailable');
    expect(result.context).toBeNull();
  });
});

describe('offline Work Item draft', () => {
  const workItemId = 'work:test';
  const data = { description: 'Original description', status: 'planned' };
  const nodeMetadata = { ledger_id: 'product', resource_type: 'work-item', schema_version: '1.0.0', data };
  const workTree = (position: number, description = data.description) => ({
    ...tree, position, snapshot: { productTree: {
      ...tree.snapshot.productTree, product: { ...tree.snapshot.productTree.product, goals: [{
        type: 'Goal' as const, id: 'goal:test', name: 'Goal', outcome: 'Outcome', jobs: [{
          type: 'Job' as const, id: 'job:test', name: 'Job', jobToBeDone: 'Job', workItems: [{
            type: 'WorkItem' as const, id: workItemId, name: 'Work', description, metadata: {
              gardenLedger: { nodeMetadata: { ...nodeMetadata, data: { ...data, description } } },
            },
          }],
        }],
      }] },
    } },
  });
  const route = vi.fn();
  const registry = { route } as unknown as DomainLedgerRegistry;
  const runtime = () => new ParticipantRuntime(registry, context, 'product:test', workItemId, directory);
  const drafts = (partition = 'participant') => new WorkItemDrafts(directory, partition, workItemId, runtime(), registry, context);

  it('retains the draft across instances and requires fresh, matching, reviewed context before proposing', async () => {
    route.mockReset();
    vi.mocked(exportProductTree).mockResolvedValueOnce(workTree(7));
    await runtime().refresh();
    const draft = await drafts().capture('Proposed description');
    expect(draft).toMatchObject({ state: 'provisional', authoritative: false, sourcePosition: 7 });
    expect(exportProductTree).toHaveBeenCalledTimes(1);
    await expect(drafts('other participant').plan(draft.draftId)).rejects.toThrow();

    vi.mocked(exportProductTree).mockRejectedValueOnce(new Error('authority unavailable'));
    expect(await drafts().plan(draft.draftId)).toMatchObject({ state: 'stale' });
    vi.mocked(exportProductTree).mockRejectedValueOnce(new LedgerOperationError('restricted', 'revoked'));
    expect(await drafts().plan(draft.draftId)).toMatchObject({ state: 'restricted' });
    await expect(drafts().capture('Another description')).rejects.toThrow('restricted');

    vi.mocked(exportProductTree).mockResolvedValueOnce(workTree(8));
    expect(await drafts().plan(draft.draftId)).toMatchObject({ state: 'stale', position: 8 });
    vi.mocked(exportProductTree).mockResolvedValueOnce(workTree(8, 'Conflicting description'));
    expect(await drafts().plan(draft.draftId, 8)).toMatchObject({ state: 'conflict', position: 8 });
    expect(route).not.toHaveBeenCalled();

    vi.mocked(exportProductTree).mockResolvedValueOnce(workTree(9));
    route.mockResolvedValueOnce({ ok: false, error: { code: 'conflict' } });
    expect(await drafts().plan(draft.draftId, 9)).toMatchObject({ state: 'conflict' });
    vi.mocked(exportProductTree).mockResolvedValueOnce(workTree(10));
    route.mockResolvedValueOnce({ ok: true, value: { id: 'plan:test', hash: 'hash', asof_seq: 10 } });
    expect(await drafts().plan(draft.draftId, 10)).toMatchObject({ state: 'planned', authoritative: false });
    expect(route).toHaveBeenLastCalledWith('product', 'plan', {
      expected_position: 10,
      intents: [{ kind: 'AmendNode', payload: {
        node_id: workItemId, title: 'Work', meta: { ...nodeMetadata, data: { ...data, description: 'Proposed description' } },
      } }],
    }, context);
  });
});
