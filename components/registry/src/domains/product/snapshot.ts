import { z } from 'zod';

// Portable snapshot validation only. It neither writes an authority nor
// manufactures a Product Version or Product Tree Version.
const text = z.string().refine((value) => value.trim().length > 0, 'Non-empty text required');
const material = z.object({ url: z.string().url(), title: text, relationship: text.optional() }).strict();
const relationship = z.object({ type: text, target: text }).strict();
const common = { id: text, name: text, materials: z.array(material).optional(), relationships: z.array(relationship).optional(), metadata: z.record(z.string(), z.unknown()).optional() };
const workItem = z.object({ ...common, type: z.literal('WorkItem'), description: text }).strict();
const job = z.object({ ...common, type: z.literal('Job'), jobToBeDone: z.union([text, z.object({ actor: text.optional(), situation: text, motivation: text, expectedOutcome: text }).strict()]), workItems: z.array(workItem).optional() }).strict();
const goal = z.object({ ...common, type: z.literal('Goal'), outcome: text, description: text.optional(), jobs: z.array(job).optional() }).strict();
const product = z.object({ ...common, type: z.literal('Product'), description: text, purpose: text, organisationGoals: z.array(text).optional(), goals: z.array(goal).optional() }).strict();
export const productTreeSnapshotSchema = z.object({ productTree: z.object({ standardVersion: z.literal('0.1'), snapshotAt: z.string().datetime({ offset: true }).optional(), productId: text.optional(), product }).strict() }).strict().superRefine((snapshot, context) => {
  const root = snapshot.productTree.product;
  const ids = new Set<string>();
  const check = (id: string) => {
    if (ids.has(id)) context.addIssue({ code: z.ZodIssueCode.custom, message: `Duplicate Product Tree identity: ${id}` });
    ids.add(id);
  };
  check(root.id);
  for (const g of root.goals ?? []) { check(g.id); for (const j of g.jobs ?? []) { check(j.id); for (const w of j.workItems ?? []) check(w.id); } }
  if (snapshot.productTree.productId !== undefined && snapshot.productTree.productId !== root.id) context.addIssue({ code: z.ZodIssueCode.custom, message: 'Snapshot Product identity does not match its root.' });
  for (const id of root.organisationGoals ?? []) if (ids.has(id)) context.addIssue({ code: z.ZodIssueCode.custom, message: 'Organisation Goal must be external to the Product Tree.' });
});
