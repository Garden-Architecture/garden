import { createHash, randomUUID } from 'node:crypto';
import { z } from 'zod';
import type { LedgerOperationContext } from '../../core/ledgers/contract.js';
import type { DomainLedgerRegistry } from '../../core/ledgers/registry.js';
import { LocalJsonStore } from '../../core/runtime-store/local-json-store.js';
import type { ParticipantWorkingSet, ParticipantRuntime } from './participant-runtime.js';
import { sessionContext } from './session.js';

const position = z.number().int().nonnegative().safe();
const draftSchema = z.object({
  contractVersion: z.literal('1'),
  authoritative: z.literal(false),
  id: z.string().uuid(),
  sourcePosition: position,
  contextDigest: z.string().regex(/^[0-9a-f]{64}$/),
  description: z.string().trim().min(1).max(4096),
}).strict();

function selectedContext(tree: NonNullable<ParticipantWorkingSet['context']>['tree'], workItemId: string) {
  const { position: _position, ...selection } = sessionContext(tree, workItemId);
  if (!selection.workItem) throw new Error('Draft requires a selected Work Item');
  return { ...selection, workItem: selection.workItem };
}

function contextDigest(selection: ReturnType<typeof selectedContext>): string {
  // Equivalent object key ordering must not create a conflict.
  const canonical = JSON.stringify(selection, (_key, value: unknown) => {
    if (typeof value !== 'object' || value === null || Array.isArray(value)) return value;
    const record = value as Record<string, unknown>;
    return Object.fromEntries(Object.keys(record).sort().map((key) => [key, record[key]]));
  });
  return createHash('sha256').update(canonical).digest('hex');
}

const nodeMetadata = z.object({
  ledger_id: z.literal('product'),
  resource_type: z.literal('work-item'),
  data: z.record(z.string(), z.unknown()),
}).passthrough();

export class WorkItemDrafts {
  private readonly store: LocalJsonStore;

  constructor(
    directory: string,
    private readonly partition: string,
    private readonly workItemId: string,
    private readonly runtime: ParticipantRuntime,
    private readonly registry: DomainLedgerRegistry,
    private readonly context: LedgerOperationContext,
  ) {
    this.store = new LocalJsonStore(directory);
  }

  private key(id: string): string {
    return JSON.stringify(['participant-work-item-draft', this.partition, this.workItemId, z.string().uuid().parse(id)]);
  }

  async capture(description: string) {
    const cached = await this.runtime.cached();
    if (!cached?.context) throw new Error('Retained Work Item context is unavailable or restricted');
    const selection = selectedContext(cached.context.tree, this.workItemId);
    const draft = draftSchema.parse({
      contractVersion: '1', authoritative: false, id: randomUUID(), sourcePosition: cached.context.tree.position,
      contextDigest: contextDigest(selection), description,
    });
    if (selection.workItem.description === draft.description) throw new Error('Draft description is unchanged');
    if (!await this.store.create(this.key(draft.id), draft)) throw new Error('Draft identity collision');
    return { state: 'provisional', authoritative: false, draftId: draft.id, sourcePosition: draft.sourcePosition };
  }

  async plan(id: string, reviewedPosition?: number) {
    const draft = draftSchema.parse(await this.store.read(this.key(id)));
    if (draft.id !== id) throw new Error('Draft identity mismatch');
    const fresh = await this.runtime.refresh();
    if (fresh.source.state !== 'fresh' || !fresh.context) return { state: fresh.source.state, draftId: id };
    const tree = fresh.context.tree;
    const selection = selectedContext(tree, this.workItemId);
    if (tree.position < draft.sourcePosition || contextDigest(selection) !== draft.contextDigest) {
      return { state: 'conflict', draftId: id, position: tree.position };
    }
    if ((reviewedPosition ?? draft.sourcePosition) !== tree.position) {
      return { state: 'stale', draftId: id, position: tree.position };
    }
    const metadata = nodeMetadata.parse(z.object({ nodeMetadata }).parse(selection.workItem.metadata?.gardenLedger).nodeMetadata);
    const result = await this.registry.route('product', 'plan', {
      expected_position: tree.position,
      intents: [{ kind: 'AmendNode', payload: {
        node_id: this.workItemId,
        title: selection.workItem.name,
        meta: { ...metadata, data: { ...metadata.data, description: draft.description } },
      } }],
    }, this.context);
    if (!result.ok) return { state: result.error.code, draftId: id };
    const plan = z.object({ id: z.string().min(1), hash: z.string().min(1), asof_seq: position }).passthrough().parse(result.value);
    if (plan.asof_seq !== tree.position) throw new Error('Draft plan position mismatch');
    return { state: 'planned', authoritative: false, draftId: id, plan };
  }
}
