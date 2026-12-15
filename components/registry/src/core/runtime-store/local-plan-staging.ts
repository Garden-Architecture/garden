import { createHash } from 'node:crypto';
import { z } from 'zod';
import type { CoordinatedRuntimeStore } from './approved-plan.js';
import type { RuntimeWriteStatus } from './contracts.js';
import { LocalJsonStore } from './local-json-store.js';
import type { RuntimeLedgerEventInput } from './write-coordinator.js';

const identity = z.string().min(1);
const planSchema = z.object({ plan_id: identity, plan_hash: identity }).strict();
const stagedSchema = planSchema.extend({ ledgerId: identity, timestamp: z.string().datetime() });
const receiptSchema = z.object({ id: identity, plan_id: identity, plan_hash: identity });
const staleProofSchema = planSchema.extend({ tenant: identity, ledger: identity, state: z.literal('stale-non-effect'), basis: z.number().int().nonnegative().safe(), position: z.number().int().nonnegative().safe() }).passthrough().refine((value) => value.position > value.basis);
const resolutionSchema = z.discriminatedUnion('kind', [z.object({ kind: z.literal('receipt'), value: receiptSchema }), z.object({ kind: z.literal('stale'), value: staleProofSchema })]);

// Immutable stage, attempt and receipt records keep recovery local to one
// participant and permit only one process to cross the effect boundary.
export class LocalPlanStaging implements CoordinatedRuntimeStore {
  private readonly store: LocalJsonStore;

  constructor(directory: string, private readonly partition: string) {
    if (!partition) throw new Error('Participant staging partition is required');
    this.store = new LocalJsonStore(directory);
  }

  private key(id: string, kind: string): string {
    return JSON.stringify(['approved-plan-staging-v1', this.partition, id, kind]);
  }

  stagedId(ledgerId: string, planId: string): string {
    if (!ledgerId || !planId) throw new Error('Plan identity required');
    return 'staged:' + createHash('sha256').update(JSON.stringify([this.partition, ledgerId, planId])).digest('hex');
  }

  async appendEvent(event: RuntimeLedgerEventInput): Promise<{ id: string; timestamp: string }> {
    const plan = planSchema.parse(event.payload);
    if (!event.ledgerId || event.type !== 'approved-plan' || event.status !== 'provisional' || event.idempotencyKey !== plan.plan_id) {
      throw new Error('Invalid provisional approved plan');
    }
    const id = this.stagedId(event.ledgerId, plan.plan_id);
    const key = this.key(id, 'stage');
    const candidate = { ...plan, ledgerId: event.ledgerId, timestamp: new Date().toISOString() };
    const staged = await this.store.create(key, candidate) ? candidate : stagedSchema.parse(await this.store.read(key));
    if (staged.plan_hash !== plan.plan_hash || staged.plan_id !== plan.plan_id || staged.ledgerId !== event.ledgerId) {
      throw new Error('Idempotency key reused with different payload');
    }
    return { id, timestamp: staged.timestamp };
  }

  async getWriteStatus(id: string): Promise<RuntimeWriteStatus | undefined> {
    const raw = await this.store.read(this.key(id, 'stage'));
    if (raw === undefined) return undefined;
    const staged = stagedSchema.parse(raw);
    const legacyReceipt = await this.store.read(this.key(id, 'receipt'));
    const rawResolution = await this.store.read(this.key(id, 'resolution'));
    const resolution = rawResolution === undefined ? undefined : resolutionSchema.parse(rawResolution);
    if (legacyReceipt !== undefined && resolution?.kind === 'receipt' && this.matchReceipt(staged, legacyReceipt).id !== resolution.value.id) throw new Error('Conflicting authoritative outcomes');
    const receipt = resolution?.kind === 'receipt' ? resolution.value : legacyReceipt;
    const stale = resolution?.kind === 'stale' ? resolution.value : undefined;
    const attempted = await this.store.read(this.key(id, 'attempt'));
    const status = { eventId: id, operationId: id, ledgerId: staged.ledgerId, attemptCount: attempted === undefined ? 0 : 1 };
    if (receipt !== undefined && stale !== undefined) throw new Error('Conflicting authoritative outcomes');
    if (stale !== undefined) {
      if (attempted !== true) throw new Error('Missing persistent attempt');
      const proof = staleProofSchema.parse(stale);
      if (proof.plan_id !== staged.plan_id || proof.plan_hash !== staged.plan_hash || proof.ledger !== staged.ledgerId) throw new Error('Unverified authoritative outcome');
      return { ...status, state: 'terminal-non-effect' };
    }
    if (receipt === undefined) return { ...status, state: attempted === undefined ? 'provisional' : 'unknown' };
    const operation = this.matchReceipt(staged, receipt);
    if (attempted !== true) throw new Error('Missing persistent attempt');
    return { ...status, state: 'confirmed', sovereignEventId: operation.id };
  }

  async beginAttempt(id: string): Promise<boolean> {
    if ((await this.getWriteStatus(id))?.state !== 'provisional') return false;
    return this.store.create(this.key(id, 'attempt'), true);
  }

  async reconcile(id: string, resolve: (planId: string) => Promise<unknown>): Promise<void> {
    const staged = stagedSchema.parse(await this.store.read(this.key(id, 'stage')));
    if (await this.store.read(this.key(id, 'attempt')) !== true) throw new Error('Missing persistent attempt');
    const operation = this.matchReceipt(staged, await resolve(staged.plan_id));
    const key = this.key(id, 'resolution');
    const legacy = await this.store.read(this.key(id, 'receipt'));
    if (legacy !== undefined && this.matchReceipt(staged, legacy).id !== operation.id) throw new Error('Conflicting authoritative receipt');
    if (!await this.store.create(key, { kind: 'receipt', value: operation })) {
      const current = resolutionSchema.parse(await this.store.read(key));
      if (current.kind !== 'receipt' || this.matchReceipt(staged, current.value).id !== operation.id) throw new Error('Conflicting authoritative receipt');
    }
  }

  // The resolver is a trusted composition port and must query the authenticated
  // target. A fabricated local proof is never authoritative.
  async reconcileStale(id: string, tenant: string, resolve: (planId: string) => Promise<unknown>): Promise<void> {
    const staged = stagedSchema.parse(await this.store.read(this.key(id, 'stage')));
    if (await this.store.read(this.key(id, 'attempt')) !== true || !tenant) throw new Error('Missing persistent attempt');
    const proof = staleProofSchema.parse(await resolve(staged.plan_id));
    if (proof.tenant !== tenant || proof.ledger !== staged.ledgerId || proof.plan_id !== staged.plan_id || proof.plan_hash !== staged.plan_hash) throw new Error('Unverified authoritative outcome');
    if (await this.store.read(this.key(id, 'receipt')) !== undefined) throw new Error('Conflicting authoritative outcomes');
    const key = this.key(id, 'resolution');
    if (!await this.store.create(key, { kind: 'stale', value: proof })) {
      const existing = resolutionSchema.parse(await this.store.read(key));
      if (existing.kind !== 'stale' || existing.value.tenant !== proof.tenant || existing.value.ledger !== proof.ledger || existing.value.plan_id !== proof.plan_id || existing.value.plan_hash !== proof.plan_hash) throw new Error('Conflicting authoritative outcomes');
    }
    // Detect a concurrent incompatible receipt before reporting the result.
    if (await this.store.read(this.key(id, 'receipt')) !== undefined) throw new Error('Conflicting authoritative outcomes');
  }

  private matchReceipt(staged: z.infer<typeof stagedSchema>, value: unknown) {
    const operation = receiptSchema.parse(value);
    if (operation.plan_id !== staged.plan_id || operation.plan_hash !== staged.plan_hash) {
      throw new Error('Unverified authoritative outcome');
    }
    return operation;
  }
}
