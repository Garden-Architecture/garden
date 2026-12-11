import { z } from 'zod';
import type { DomainLedgerRegistry } from '../../core/ledgers/registry.js';
import { effectiveBehalfOfChain, LedgerOperationError, type LedgerOperationContext } from '../../core/ledgers/contract.js';
import { LocalJsonStore } from '../../core/runtime-store/local-json-store.js';
import { evaluateWorkingSet, type WorkingSetFinding, type WorkingSetSourceState } from '../../core/context/working-set-coherence.js';
import { exportProductTree } from './export-tree.js';
import { productTreeSnapshotSchema } from './snapshot.js';
import { sessionContext } from './session.js';

const treeSchema = z.object({
  position: z.number().int().nonnegative().safe(),
  snapshot: productTreeSnapshotSchema,
  versionReferences: z.array(z.unknown()),
  recordedSelections: z.array(z.unknown()),
}).strict();

const recordSchema = z.object({
  contractVersion: z.literal('1'),
  authoritative: z.literal(false),
  effectAuthority: z.literal('hosted-ledger'),
  subject: z.string().min(1),
  productId: z.string().min(1),
  workItemId: z.string().min(1).optional(),
  savedAt: z.string().datetime({ offset: true }),
  source: z.object({
    authority: z.object({ tenant: z.string().min(1), ledger: z.literal('product') }).strict(),
    purpose: z.literal('product-tree'),
    state: z.enum(['fresh', 'stale', 'unavailable', 'restricted']),
    position: z.number().int().nonnegative().safe().optional(),
    observedAt: z.string().datetime({ offset: true }).optional(),
  }).strict(),
  context: z.object({ tree: treeSchema }).strict().nullable(),
  limitations: z.array(z.string().min(1)),
}).strict();

type ExportedTree = Awaited<ReturnType<typeof exportProductTree>>;
type StoredWorkingSet = z.infer<typeof recordSchema> & { context: { tree: ExportedTree } | null };

export interface ParticipantWorkingSet extends StoredWorkingSet {
  session?: unknown;
  coherence: WorkingSetFinding;
}

const baseLimitations = [
  'The working set is local derived context, not a Ledger fact or Product Tree Version.',
  'The Product Ledger was read independently and the set is not an atomic multi-Ledger snapshot.',
  'Every effect still requires current authentication and Garden Gate authority at the hosted Ledger.',
  'Record-level disclosure policy is not implemented in this profile; access is scoped to the Ledger read.',
];

function storedKey(context: LedgerOperationContext, productId: string, workItemId?: string): string {
  return JSON.stringify(['participant-working-set', context.tenantId, context.namespaceId, context.actorId, effectiveBehalfOfChain(context), productId, workItemId ?? '']);
}

function stateFromError(error: unknown, hasCached: boolean): WorkingSetSourceState {
  const denied = error instanceof LedgerOperationError && (error.code === 'restricted' || error.code === 'policy-denied');
  if (denied) return 'restricted';
  return hasCached ? 'stale' : 'unavailable';
}

// A participant-owned working-context cache. Its Core composition validates the
// local Product view, while mutation authority remains exclusively hosted.
export class ParticipantRuntime {
  private readonly store: LocalJsonStore;

  constructor(
    private readonly registry: DomainLedgerRegistry,
    private readonly context: LedgerOperationContext,
    private readonly productId: string,
    private readonly workItemId: string | undefined,
    stateDirectory: string,
    private readonly now: () => Date = () => new Date(),
  ) {
    if (!context.actorId || !context.namespaceId) throw new Error('Participant cache partition is required');
    this.store = new LocalJsonStore(stateDirectory);
  }

  private output(record: StoredWorkingSet): ParticipantWorkingSet {
    const context = record.context === null
      ? null
      : record.context;
    const session = context === null || record.workItemId === undefined
      ? undefined
      : sessionContext(context.tree, record.workItemId);
    return {
      ...record,
      ...(session === undefined ? {} : { session }),
      coherence: evaluateWorkingSet({ subject: record.subject, authority: record.source.authority, state: record.source.state, ...(record.source.position === undefined ? {} : { position: record.source.position }) }),
    };
  }

  private async load(): Promise<StoredWorkingSet | undefined> {
    const raw = await this.store.read(storedKey(this.context, this.productId, this.workItemId));
    if (raw === undefined) return undefined;
    const parsed = recordSchema.safeParse(raw);
    if (!parsed.success) throw new Error('Participant working set is invalid');
    const record = parsed.data as StoredWorkingSet;
    if (record.subject !== this.productId || record.productId !== this.productId || record.workItemId !== this.workItemId || record.source.authority.tenant !== this.context.tenantId) throw new Error('Participant working set identity mismatch');
    return record;
  }

  private build(tree: ExportedTree, state: WorkingSetSourceState): StoredWorkingSet {
    if (this.workItemId !== undefined) sessionContext(tree, this.workItemId);
    const savedAt = this.now().toISOString();
    return {
      contractVersion: '1', authoritative: false, effectAuthority: 'hosted-ledger', subject: this.productId,
      productId: this.productId,
      ...(this.workItemId === undefined ? {} : { workItemId: this.workItemId }),
      savedAt,
      source: { authority: { tenant: this.context.tenantId, ledger: 'product' }, purpose: 'product-tree', state, position: tree.position, ...(state === 'fresh' ? { observedAt: savedAt } : {}) },
      context: { tree },
      limitations: [...baseLimitations],
    };
  }

  async refresh(): Promise<ParticipantWorkingSet> {
    let tree: ExportedTree;
    try {
      tree = await exportProductTree(this.registry, this.context, this.productId);
    } catch (error) {
      const cached = await this.load();
      const detected = stateFromError(error, cached !== undefined);
      // Once denied, an outage cannot restore access to the retained bytes.
      const state = cached?.source.state === 'restricted' ? 'restricted' : detected;
      const reason = state === 'restricted'
        ? 'The hosted Ledger denied this participant read; cached context is withheld.'
        : state === 'stale'
          ? 'Current authority could not be verified; the retained working set is stale.'
          : 'No current working set is available.';
      if (cached === undefined) {
        const record: StoredWorkingSet = {
          contractVersion: '1', authoritative: false, effectAuthority: 'hosted-ledger', subject: this.productId,
          productId: this.productId,
          ...(this.workItemId === undefined ? {} : { workItemId: this.workItemId }),
          savedAt: this.now().toISOString(),
          source: { authority: { tenant: this.context.tenantId, ledger: 'product' }, purpose: 'product-tree', state },
          context: null,
          limitations: [...baseLimitations, reason],
        };
        return this.output(record);
      }
      const record: StoredWorkingSet = { ...cached, source: { ...cached.source, state }, limitations: [...baseLimitations, reason] };
      if (state === 'restricted') await this.store.write(storedKey(this.context, this.productId, this.workItemId), record);
      return this.output(state === 'restricted' ? { ...record, context: null } : record);
    }
    const record = this.build(tree, 'fresh');
    await this.store.write(storedKey(this.context, this.productId, this.workItemId), record);
    return this.output(record);
  }

  async cached(): Promise<ParticipantWorkingSet | undefined> {
    const record = await this.load();
    if (record === undefined) return undefined;
    if (record.source.state === 'restricted') return this.output({ ...record, context: null });
    const stale: StoredWorkingSet = {
      ...record,
      source: { ...record.source, state: 'stale' },
      limitations: [...baseLimitations, 'This process loaded the local working set without contacting the hosted Ledger.'],
    };
    return this.output(stale);
  }
}
