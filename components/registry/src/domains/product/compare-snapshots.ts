import { createHash } from 'node:crypto';
import { productTreeSnapshotSchema } from './snapshot.js';

type Tree = ReturnType<typeof productTreeSnapshotSchema.parse>;
type Node = Tree['productTree']['product'] | NonNullable<Tree['productTree']['product']['goals']>[number] | NonNullable<NonNullable<Tree['productTree']['product']['goals']>[number]['jobs']>[number] | NonNullable<NonNullable<NonNullable<Tree['productTree']['product']['goals']>[number]['jobs']>[number]['workItems']>[number];

function stable(value: unknown): string {
  return JSON.stringify(value, (_key, v: unknown) => v && typeof v === 'object' && !Array.isArray(v) ? Object.fromEntries(Object.entries(v as Record<string, unknown>).sort(([a], [b]) => a.localeCompare(b))) : v);
}
function sorted<T>(items: readonly T[] | undefined, key: (item: T) => string): T[] { return [...(items ?? [])].sort((a, b) => key(a).localeCompare(key(b))); }
function semantic(node: Node): Record<string, unknown> {
  const metadata = { ...(node.metadata ?? {}) };
  // This envelope is a reference-implementation preservation aid, not a
  // standard field. Its retention needs a separate identity/evidence audit.
  delete metadata.gardenLedger;
  const out: Record<string, unknown> = {
    id: node.id, type: node.type, name: node.name, metadata,
    materials: sorted(node.materials, (m) => stable([m.url, m.title, m.relationship ?? ''])),
    relationships: sorted(node.relationships, (r) => stable([r.type, r.target])),
  };
  if (node.type === 'Product') { out.description = node.description; out.purpose = node.purpose; out.organisationGoals = sorted(node.organisationGoals, (x) => x); out.goals = sorted(node.goals, (x) => x.id).map(semantic); }
  if (node.type === 'Goal') { out.outcome = node.outcome; if (node.description !== undefined) out.description = node.description; out.jobs = sorted(node.jobs, (x) => x.id).map(semantic); }
  if (node.type === 'Job') { out.jobToBeDone = node.jobToBeDone; out.workItems = sorted(node.workItems, (x) => x.id).map(semantic); }
  if (node.type === 'WorkItem') out.description = node.description;
  return out;
}

// A conservative comparison of the supported v0.1 snapshot representation.
// It does not establish semantic quality, history, Material bytes, external
// authority, or equality of optional implementation-specific identity envelopes.
export function compareProductSnapshots(intended: unknown, actual: unknown): { equivalent: boolean; intendedDigest: string; actualDigest: string; limitations: string[] } {
  const a = productTreeSnapshotSchema.parse(intended), b = productTreeSnapshotSchema.parse(actual);
  const left = stable(semantic(a.productTree.product)), right = stable(semantic(b.productTree.product));
  const digest = (x: string) => createHash('sha256').update(x).digest('hex');
  return { equivalent: left === right, intendedDigest: digest(left), actualDigest: digest(right), limitations: ['Snapshot capture time is excluded; it is not Product creation or Ledger history.', 'Implementation-specific gardenLedger envelopes, external authority, Material bytes and semantic quality require separate review.'] };
}
