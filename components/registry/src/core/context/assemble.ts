import type { DomainLedgerRegistry } from '../ledgers/registry.js';
import type { LedgerOperationContext } from '../ledgers/contract.js';

export type SourceState = 'available' | 'unavailable' | 'restricted';

export interface SourceView {
  authority: { tenant: string; ledger: string };
  purpose: string;
  state: SourceState;
  position?: number;
  value?: unknown;
}
export interface WorkingSet {
  contractVersion: '1';
  subject: string;
  consistency: 'independent-ledger-reads';
  sources: SourceView[];
  limitations: string[];
}
export interface ContextRequest { ledger: string; purpose: string; query: Record<string, string> }
// Reads are independently authorized and versioned; missing sources remain
// unavailable-or-restricted rather than being converted into negative facts.
export async function assembleContext(registry: DomainLedgerRegistry, context: LedgerOperationContext, subject: string, requests: ContextRequest[]): Promise<WorkingSet> {
  const sources = await Promise.all(requests.map(async ({ ledger, query, purpose }): Promise<SourceView> => {
    const result = await registry.route(ledger, 'read', query, context);
    if (!result.ok) {
      const denied = result.error.code === 'restricted' || result.error.code === 'policy-denied';
      return { authority: { tenant: context.tenantId, ledger }, purpose, state: denied ? 'restricted' : 'unavailable' };
    }
    const value = result.value as { authority?: { tenant?: unknown; ledger?: unknown }; position?: unknown };
    if (value?.authority?.tenant !== context.tenantId || value.authority.ledger !== ledger || !Number.isSafeInteger(value.position) || Number(value.position) < 0) return { authority: { tenant: context.tenantId, ledger }, purpose, state: 'unavailable' };
    return { authority: { tenant: context.tenantId, ledger }, purpose, state: 'available', position: Number(value.position), value };
  }));
  return { contractVersion: '1', subject, consistency: 'independent-ledger-reads', sources, limitations: ['Each Ledger was read separately; the set is not an atomic cross-Ledger snapshot.', 'Read scope is Ledger-wide in this local profile; record-level disclosure policy is not implemented.'] };
}
