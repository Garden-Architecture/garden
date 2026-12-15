import type { LedgerOperationContext, LedgerResult } from '../ledgers/contract.js';
import { RuntimeWriteCoordinator, type RuntimeLedgerStore } from './write-coordinator.js';

// Runtime persistence and Ledger routing are separately provided by the
// participant composition. Neither a staged plan nor a transport response is
// authority for an effect; the Ledger must enforce its own Gate and validation.
export interface CoordinatedRuntimeStore extends RuntimeLedgerStore {
  beginAttempt(id: string): Promise<boolean>;
  reconcile(id: string, resolve: (planId: string) => Promise<unknown>): Promise<void>;
}
export interface LedgerRouter {
  route(ledgerId: string, action: 'apply' | 'history', input: unknown, context: LedgerOperationContext): Promise<LedgerResult<unknown>>;
}
export interface ApprovedPlanRequest {
  ledgerId: string;
  planId: string;
  planHash: string;
  approvalId: string;
  context: LedgerOperationContext;
}
export type CoordinatedPlanResult =
  | { state: 'confirmed'; stagingId: string; operationId: string }
  | { state: 'unknown'; stagingId: string };

// Read-only recovery can be performed by another authorized participant with
// the exact Ledger-qualified Plan and hash. A missing receipt is not proof of
// rejection or permission to retry. This does not alter another Runtime Store.
export async function inspectApprovedPlan(
  router: LedgerRouter,
  request: Pick<ApprovedPlanRequest, 'ledgerId' | 'planId' | 'planHash' | 'context'>,
): Promise<{ state: 'confirmed'; operationId: string } | { state: 'restricted' | 'unknown' }> {
  if (!request.ledgerId || !request.planId || !request.planHash) throw new Error('Plan identity required');
  try {
    const reply = await router.route(request.ledgerId, 'history', { plan_id: request.planId }, request.context);
    if (!reply.ok) return { state: reply.error.code === 'restricted' ? 'restricted' : 'unknown' };
    const operation = reply.value as { id?: unknown; plan_id?: unknown; plan_hash?: unknown };
    if (!operation || typeof operation.id !== 'string' || !operation.id || operation.plan_id !== request.planId || operation.plan_hash !== request.planHash) return { state: 'unknown' };
    return { state: 'confirmed', operationId: operation.id };
  } catch { return { state: 'unknown' }; }
}

export async function coordinateApprovedPlan(store: CoordinatedRuntimeStore, router: LedgerRouter, request: ApprovedPlanRequest): Promise<CoordinatedPlanResult> {
  if (!request.ledgerId || !request.planId || !request.planHash || !request.approvalId) throw new Error('Plan and approval identity required');
  const staged = await new RuntimeWriteCoordinator(store).write({ action: 'proposal.create', online: true, event: { type: 'approved-plan', ledgerId: request.ledgerId, idempotencyKey: request.planId, payload: { plan_id: request.planId, plan_hash: request.planHash } } });
  if (!staged.ok) throw new Error('Could not stage plan');
  const id = staged.status.eventId;
  // Reuse confirmed receipts without a new effect; an unknown attempt is
  // resolved by authoritative history, never blindly dispatched a second time.
  if (await store.beginAttempt(id)) {
    try {
      await router.route(request.ledgerId, 'apply', { plan_id: request.planId, plan_hash: request.planHash, approval_id: request.approvalId }, request.context);
    } catch { /* A transport exception cannot establish the effect outcome. */ }
  }
  try {
    const reply = await router.route(request.ledgerId, 'history', { plan_id: request.planId }, request.context);
    if (!reply.ok) throw new Error('Authoritative history unavailable');
    const operation = reply.value as { id?: unknown; plan_id?: unknown; plan_hash?: unknown };
    if (!operation || typeof operation.id !== 'string' || !operation.id || operation.plan_id !== request.planId || operation.plan_hash !== request.planHash) throw new Error('Authoritative history conflicts');
    await store.reconcile(id, async () => operation);
    const status = await store.getWriteStatus(id);
    if (status?.state === 'confirmed' && status.sovereignEventId === operation.id) return { state: 'confirmed', stagingId: id, operationId: operation.id };
  } catch { /* Keep uncertainty durable for a later authenticated read. */ }
  return { state: 'unknown', stagingId: id };
}
