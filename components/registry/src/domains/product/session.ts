import { z } from 'zod';
import { productTreeSnapshotSchema } from './snapshot.js';

type ExportedTree = { position: number; snapshot: z.infer<typeof productTreeSnapshotSchema>; versionReferences: unknown[]; recordedSelections: unknown[] };

// A view of authenticated, position-consistent Ledger context, not a new store.
export function sessionContext(tree: ExportedTree, workItemId?: string) {
  const product = tree.snapshot.productTree.product;
  if (!workItemId) return { position: tree.position, product, versionReferences: tree.versionReferences, recordedSelections: tree.recordedSelections };
  for (const goal of product.goals ?? []) for (const job of goal.jobs ?? []) for (const workItem of job.workItems ?? []) {
    if (workItem.id === workItemId) {
      const { goals: _goals, ...productContext } = product;
      const { jobs: _jobs, ...goalContext } = goal;
      const { workItems: _workItems, ...jobContext } = job;
      const wanted = new Set((workItem.relationships ?? []).filter((r) => r.type === 'depends-on').map((r) => r.target));
      const dependencies = (product.goals ?? []).flatMap((g) => (g.jobs ?? []).flatMap((j) => (j.workItems ?? []).filter((w) => wanted.has(w.id))));
      if (dependencies.length !== wanted.size) throw new Error('Dependency context unavailable');
      return { position: tree.position, product: productContext, goal: goalContext, job: jobContext, workItem, dependencies, versionReferences: tree.versionReferences, recordedSelections: tree.recordedSelections };
    }
  }
  throw new Error('Work Item unavailable in Product context');
}
