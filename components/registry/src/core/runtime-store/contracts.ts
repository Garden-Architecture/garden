export const runtimeStorageClasses = [
  'durable-fact',
  'provisional-fact',
  'projection',
  'cache',
  'telemetry',
  'operational-status',
  'derived-context',
  'execution-state',
] as const;

export type RuntimeStorageClass = (typeof runtimeStorageClasses)[number];
export type RuntimeAuthority = 'sovereign' | 'local-provisional' | 'derived' | 'external-reference' | 'core-authority';

export interface RuntimeRecordMetadata {
  storageClass: RuntimeStorageClass;
  authority: RuntimeAuthority;
  schemaVersion: number;
}

export const runtimeWriteStates = [
  'provisional',
  'queued',
  'syncing',
  'unknown',
  'retryable-error',
  'confirmed',
  'terminal-non-effect',
  'rejected',
  'terminal-error',
] as const;

export type RuntimeWriteState = (typeof runtimeWriteStates)[number];

const legalWriteStateTransitions: Record<RuntimeWriteState, RuntimeWriteState[]> = {
  provisional: ['queued', 'syncing', 'rejected', 'terminal-error'],
  queued: ['syncing', 'rejected', 'terminal-error'],
  syncing: ['confirmed', 'unknown', 'rejected', 'retryable-error', 'terminal-error'],
  unknown: ['confirmed', 'terminal-non-effect', 'rejected'],
  'retryable-error': ['queued', 'syncing', 'rejected', 'terminal-error'],
  confirmed: [],
  'terminal-non-effect': [],
  rejected: [],
  'terminal-error': [],
};

export function canTransitionRuntimeWrite(
  from: RuntimeWriteState,
  to: RuntimeWriteState,
): boolean {
  return from === to || legalWriteStateTransitions[from].includes(to);
}

export interface RuntimeWriteStatus {
  eventId: string;
  operationId: string;
  ledgerId: string;
  state: RuntimeWriteState;
  attemptCount: number;
  nextAttemptAt?: string;
  lastError?: string;
  sovereignEventId?: string;
}

export interface RuntimeStorageRule {
  storageClass: RuntimeStorageClass;
  retainedByDefault: boolean;
  replicatedByDefault: boolean;
  authoritative: boolean;
  notes: string;
}

export const runtimeStorageRules: RuntimeStorageRule[] = [
  { storageClass: 'durable-fact', retainedByDefault: true, replicatedByDefault: true, authoritative: true, notes: 'Confirmed copy of a sovereign fact.' },
  { storageClass: 'provisional-fact', retainedByDefault: true, replicatedByDefault: true, authoritative: false, notes: 'Awaiting sovereign acceptance or rejection.' },
  { storageClass: 'projection', retainedByDefault: false, replicatedByDefault: false, authoritative: false, notes: 'Rebuildable view over versioned sources.' },
  { storageClass: 'cache', retainedByDefault: false, replicatedByDefault: false, authoritative: false, notes: 'Replaceable performance copy.' },
  { storageClass: 'telemetry', retainedByDefault: false, replicatedByDefault: false, authoritative: false, notes: 'Operational measurement, not a business fact.' },
  { storageClass: 'operational-status', retainedByDefault: false, replicatedByDefault: false, authoritative: false, notes: 'Current health/worker status.' },
  { storageClass: 'derived-context', retainedByDefault: false, replicatedByDefault: false, authoritative: false, notes: 'Recomputable context assembled for a bounded request.' },
  { storageClass: 'execution-state', retainedByDefault: true, replicatedByDefault: false, authoritative: false, notes: 'Recoverable local state for an in-progress run.' },
];

const telemetryPrefixes = ['tool.', 'web.search.', 'web.fetch.', 'talent.', 'router.', 'preprocessor.'];
const telemetryTypes = new Set([
  'policy.check',
  'routing.evaluated',
  'realtime.routing',
  'realtime.decision',
  'context.source_selected',
  'chat.tools.mode',
  'chat.execution.path',
]);

export const runtimeEventFamilyPolicies = [
  { family: 'product.*', storageClass: 'durable-fact', owner: 'product-ledger' },
  { family: 'personal.*', storageClass: 'durable-fact', owner: 'personal-ledger' },
  { family: 'trusted_connections.*', storageClass: 'durable-fact', owner: 'trusted-connections-ledger' },
  { family: 'conversation.*|message.*|memory.*|document.*', storageClass: 'durable-fact', owner: 'home-compatibility' },
  { family: 'permission.*', storageClass: 'durable-fact', owner: 'ctrl-dot' },
  { family: 'tool.*|web.*|talent.*|router.*|preprocessor.*', storageClass: 'telemetry', owner: 'core-observability' },
  { family: 'policy.check', storageClass: 'telemetry', owner: 'ctrl-dot', mixedPayloadRisk: 'policy decision evidence must move to Decision Ledger; latency/debug stays telemetry' },
  { family: 'chat.execution.path', storageClass: 'telemetry', owner: 'home-orchestration', mixedPayloadRisk: 'may contain durable evidence and model telemetry in one payload' },
] as const;

export function classifyRuntimeEvent(
  type: string,
  status: 'provisional' | 'confirmed' | 'rejected',
): RuntimeRecordMetadata {
  if (telemetryTypes.has(type) || telemetryPrefixes.some((prefix) => type.startsWith(prefix))) {
    return { storageClass: 'telemetry', authority: 'derived', schemaVersion: 1 };
  }
  return {
    storageClass: status === 'confirmed' ? 'durable-fact' : 'provisional-fact',
    authority: status === 'confirmed' ? 'sovereign' : 'local-provisional',
    schemaVersion: 1,
  };
}

export type OfflineDisposition =
  | 'provisional-safe'
  | 'sovereign-confirmation-required'
  | 'fail-closed'
  | 'cached-policy-allowed'
  | 'human-review-required';

export interface OfflineActionRule {
  actionPrefix: string;
  disposition: OfflineDisposition;
  maxCachedPolicyAgeMs?: number;
}

export const offlineActionRules: OfflineActionRule[] = [
  { actionPrefix: 'read.', disposition: 'cached-policy-allowed', maxCachedPolicyAgeMs: 300_000 },
  { actionPrefix: 'telemetry.', disposition: 'provisional-safe' },
  { actionPrefix: 'proposal.', disposition: 'provisional-safe' },
  { actionPrefix: 'ledger.write.low-risk', disposition: 'human-review-required' },
  { actionPrefix: 'ledger.write', disposition: 'sovereign-confirmation-required' },
  { actionPrefix: 'authority.', disposition: 'fail-closed' },
  { actionPrefix: 'external-effect.', disposition: 'fail-closed' },
];

export function offlineDispositionFor(action: string): OfflineActionRule {
  const matches = offlineActionRules
    .filter((rule) => action.startsWith(rule.actionPrefix))
    .sort((a, b) => b.actionPrefix.length - a.actionPrefix.length);
  return matches[0] ?? { actionPrefix: '*', disposition: 'fail-closed' };
}
