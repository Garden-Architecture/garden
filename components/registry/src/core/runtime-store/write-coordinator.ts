// Narrow persistence port: runtime staging remains replaceable and non-authoritative.
export interface RuntimeLedgerEventInput { type: string; payload: Record<string, unknown>; ledgerId?: string; idempotencyKey?: string; status?: 'provisional' }
export interface RuntimeLedgerStore {
  appendEvent(event: RuntimeLedgerEventInput): Promise<{ id: string; timestamp: string }>;
  getWriteStatus(id: string): Promise<RuntimeWriteStatus | undefined>;
}
import { offlineDispositionFor, type OfflineDisposition, type RuntimeWriteStatus } from './contracts.js';

export interface RuntimeWriteRequest {
  action: string;
  event: Omit<RuntimeLedgerEventInput, 'status'>;
  online: boolean;
  cachedPolicyEvaluatedAt?: string;
  humanApproved?: boolean;
}

export type RuntimeWriteDecision =
  | { ok: true; disposition: OfflineDisposition; status: RuntimeWriteStatus }
  | {
      ok: false;
      disposition: OfflineDisposition;
      reason: 'authority-unavailable' | 'cached-policy-expired' | 'human-review-required';
    };

export class RuntimeWriteCoordinator {
  constructor(private readonly store: RuntimeLedgerStore) {}

  async write(request: RuntimeWriteRequest): Promise<RuntimeWriteDecision> {
    const rule = offlineDispositionFor(request.action);
    if (!request.online) {
      if (rule.disposition === 'fail-closed' || rule.disposition === 'sovereign-confirmation-required') {
        return { ok: false, disposition: rule.disposition, reason: 'authority-unavailable' };
      }
      if (rule.disposition === 'human-review-required' && !request.humanApproved) {
        return { ok: false, disposition: rule.disposition, reason: 'human-review-required' };
      }
      if (rule.disposition === 'cached-policy-allowed') {
        const evaluatedAt = Date.parse(request.cachedPolicyEvaluatedAt ?? '');
        const age = Date.now() - evaluatedAt;
        if (!Number.isFinite(evaluatedAt) || age < 0 || age > (rule.maxCachedPolicyAgeMs ?? 0)) {
          return { ok: false, disposition: rule.disposition, reason: 'cached-policy-expired' };
        }
      }
    }
    const created = await this.store.appendEvent({ ...request.event, status: 'provisional' });
    const status = await this.store.getWriteStatus(created.id);
    if (!status) throw new Error(`Runtime Store did not return status for ${created.id}`);
    return { ok: true, disposition: rule.disposition, status };
  }
}
