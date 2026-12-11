import type { DomainLedgerRegistry } from '../../core/ledgers/registry.js';
import type { LedgerOperationContext } from '../../core/ledgers/contract.js';
import { assembleContext, type ContextRequest } from '../../core/context/assemble.js';

// Work supplies its own source choices; the Core assembler remains domain-neutral.
export function assembleWorkContext(registry: DomainLedgerRegistry, context: LedgerOperationContext, target: string, manager: string, decision: string, observation?: string) {
  const requests: ContextRequest[] = [
    { ledger: 'target', purpose: 'relationships', query: { from: target } },
    { ledger: 'people', purpose: 'authority', query: { id: manager } },
    { ledger: 'decision', purpose: 'approval', query: { id: decision } },
  ];
  if (observation) requests.push({ ledger: 'decision', purpose: 'observation', query: { id: observation } });
  return assembleContext(registry, context, target, requests);
}
