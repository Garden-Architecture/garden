import type { DomainLedgerManifest } from '../extensions/manifest.js';

export const DOMAIN_LEDGER_CONTRACT_VERSION = '1' as const;

export interface LedgerOperationContext {
  actorId: string;
  behalfOfChain?: string[];
  /** Compatibility alias for callers that can express only one delegation hop. */
  behalfOfId?: string;
  tenantId: string;
  namespaceId: string;
  correlationId: string;
  capabilities: string[];
}

export function effectiveBehalfOfChain(context: LedgerOperationContext): string[] {
  if (context.behalfOfChain?.length) return context.behalfOfChain;
  return context.behalfOfId ? [context.behalfOfId] : [];
}

export interface LedgerStructuredError {
  code:
    | 'unknown-ledger'
    | 'ledger-disabled'
    | 'ledger-unhealthy'
    | 'invalid-request'
    | 'policy-denied'
    | 'restricted'
    | 'conflict'
    | 'unavailable';
  message: string;
  ledgerId?: string;
  retryable: boolean;
  details?: Record<string, unknown>;
}

export type LedgerResult<T> =
  | { ok: true; value: T }
  | { ok: false; error: LedgerStructuredError };

// Preserve the Ledger's structured refusal through domain-level composition so
// a participant can distinguish unavailable information from denied access.
export class LedgerOperationError extends Error {
  constructor(
    readonly code: LedgerStructuredError['code'],
    message: string,
    readonly ledgerId?: string,
    readonly retryable = false,
  ) {
    super(message);
    this.name = 'LedgerOperationError';
  }
}

export interface DomainLedgerAdapter {
  readonly contractVersion: typeof DOMAIN_LEDGER_CONTRACT_VERSION;
  readonly manifest: DomainLedgerManifest;
  plan(input: unknown, context: LedgerOperationContext): Promise<LedgerResult<unknown>>;
  apply(plan: unknown, context: LedgerOperationContext): Promise<LedgerResult<unknown>>;
  read(query: unknown, context: LedgerOperationContext): Promise<LedgerResult<unknown>>;
  history(query: unknown, context: LedgerOperationContext): Promise<LedgerResult<unknown>>;
  health(): Promise<{ ok: boolean; details?: Record<string, unknown> }>;
  sync?(context: LedgerOperationContext): Promise<LedgerResult<unknown>>;
}
