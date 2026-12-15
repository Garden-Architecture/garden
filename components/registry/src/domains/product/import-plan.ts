import { createHash } from 'node:crypto';
import { z } from 'zod';
import { productTreeSnapshotSchema } from './snapshot.js';
import { productResourceSchemas } from './manifest.js';
import { parseQualifiedReference } from './qualified-reference.js';

export interface ProductIntent { kind: 'CreateNode' | 'CreateLink' | 'CreateMaterial'; payload: Record<string, unknown> }
type Metadata = Record<string, unknown>;
const ledgerEnvelope = z.object({
  nodeMetadata: z.object({ ledger_id: z.literal('product'), resource_type: z.string(), schema_version: z.literal('1.0.0'), data: z.record(z.string(), z.unknown()) }).passthrough(),
  relationships: z.array(z.object({ id: z.string().min(1), type: z.string().min(1), target: z.string().min(1), metadata: z.record(z.string(), z.unknown()) }).strict()),
  materials: z.array(z.object({ id: z.string().min(1), url: z.string().url(), metadata: z.record(z.string(), z.unknown()), mediaType: z.string().min(1).optional(), byteSize: z.number().int().nonnegative().safe().optional(), hash: z.string().min(1).optional() }).strict()),
  contributions: z.array(z.object({ id:z.string().min(1), title:z.string().min(1), target:z.string().min(1), nodeMetadata:z.record(z.string(),z.unknown()) }).strict()).optional(),
}).strict();
type Envelope = z.infer<typeof ledgerEnvelope>;

// Compilation is pure and provisional: it neither writes nor approves a plan.
// Unsupported source information fails closed instead of disappearing.
export function compileSnapshot(input: unknown, options?: { productTenant: string }): ProductIntent[] {
  const { productTree } = productTreeSnapshotSchema.parse(input);
  const root = productTree.product;
  const nodes: ProductIntent[] = [];
  const links: ProductIntent[] = [];
  const materials: ProductIntent[] = [];
  const workIds = new Set<string>();
  const pending: Array<{ from: string; to: string; type: string; envelope?: Envelope }> = [];
  const envelope = (metadata: Metadata | undefined, type: string): { data: Metadata; source?: Envelope; clean: Metadata } => {
    const clean = { ...metadata };
    const raw = clean.gardenLedger;
    delete clean.gardenLedger;
    if (raw === undefined) return { data: {}, clean };
    const source = ledgerEnvelope.parse(raw);
    if (source.nodeMetadata.resource_type !== type) throw new Error('Ledger identity envelope type mismatch');
    return { source, data: source.nodeMetadata.data, clean };
  };
  const rejectUnsupported = (node: { relationships?: Array<{ type: string; target: string }> }, allowWorkLinks: boolean) => {
    for (const relationship of node.relationships ?? []) {
      if (!allowWorkLinks || !['depends-on', 'supersedes'].includes(relationship.type)) throw new Error('External relationship import is not yet supported');
    }
  };
  const addNode = (id: string, title: string, type: keyof typeof productResourceSchemas, data: Metadata, source?: Envelope) => {
    productResourceSchemas[type].parse(data);
    nodes.push({ kind: 'CreateNode', payload: { node_id: id, title, meta: { ...(source?.nodeMetadata ?? {}), ledger_id: 'product', resource_type: type, schema_version: '1.0.0', data } } });
  };
  const addMaterials = (node: { id: string; materials?: Array<{ url: string; title: string; relationship?: string }> }, source?: Envelope) => {
    const incoming = node.materials ?? [];
    if (source && source.materials.length !== incoming.length) throw new Error('Material identity envelope does not match snapshot');
    for (const [index, material] of incoming.entries()) {
      const previous = source?.materials[index];
      if (previous && (previous.url !== material.url || previous.metadata.title !== material.title || previous.metadata.relationship !== material.relationship)) throw new Error('Material identity envelope does not match snapshot');
      const id = previous?.id ?? `product-material:${createHash('sha256').update(JSON.stringify([node.id, material.url, material.title, index])).digest('hex')}`;
      if (materials.some((item) => item.payload.material_id === id)) throw new Error('Duplicate Material identity');
      materials.push({ kind: 'CreateMaterial', payload: { material_id: id, node_id: node.id, content_ref: material.url, ...(previous?.mediaType !== undefined ? { media_type: previous.mediaType } : {}), ...(previous?.byteSize !== undefined ? { byte_size: previous.byteSize } : {}), ...(previous?.hash !== undefined ? { hash: previous.hash } : {}), meta: previous?.metadata ?? { title: material.title, ...(material.relationship ? { relationship: material.relationship } : {}) } } });
    }
  };
  const addLink = (type: string, from: string, to: string, source?: Envelope) => {
    const matches = source?.relationships.filter((r) => r.type === type && r.target === to) ?? [];
    if (source && matches.length !== 1) throw new Error('Relationship identity envelope does not match snapshot');
    const id = matches[0]?.id ?? `product-link:${createHash('sha256').update(JSON.stringify([type, from, to])).digest('hex')}`;
    if (links.some((link) => link.payload.link_id === id)) throw new Error('Duplicate relationship');
    links.push({ kind: 'CreateLink', payload: { link_id: id, from_node_id: from, to_node_id: to, type, ...(matches[0] ? { meta: matches[0].metadata } : {}) } });
  };
  const verifyLinkCount = (source: Envelope | undefined, count: number) => { if (source && source.relationships.length !== count) throw new Error('Relationship identity envelope contains unsupported facts'); };
  rejectUnsupported(root, false);
  const product = envelope(root.metadata, 'product');
  addMaterials(root, product.source);
  addNode(root.id, root.name, 'product', { ...product.data, description: root.description, purpose: root.purpose, snapshotMetadata: product.clean, importSource: product.data.importSource ?? { standardVersion: productTree.standardVersion, ...(productTree.snapshotAt ? { snapshotAt: productTree.snapshotAt } : {}) } }, product.source);
  if (root.organisationGoals?.length && (!options?.productTenant || !options.productTenant.trim())) throw new Error('Product authority is required for Organisation Goal references');
  if (product.source?.contributions && product.source.contributions.length !== (root.organisationGoals ?? []).length) throw new Error('Contribution identity envelope does not match snapshot');
  for (const reference of root.organisationGoals ?? []) {
    const target = parseQualifiedReference(reference);
    if (target.ledger !== 'organisation') throw new Error('Organisation Goal reference requires Organisation Ledger');
    const from = { tenant: options!.productTenant, ledger: 'product', id: root.id };
    const matches = product.source?.contributions?.filter((item) => item.target === reference) ?? [];
    if (product.source?.contributions && matches.length !== 1) throw new Error('Contribution identity envelope does not match snapshot');
    const prior = matches[0];
    const priorMeta = prior?.nodeMetadata;
    const priorData = priorMeta?.data as Record<string, unknown> | undefined;
    const oldTarget = priorData?.to as Record<string, unknown> | undefined;
    if (prior && (priorMeta?.ledger_id !== 'product' || priorMeta?.resource_type !== 'product-contribution' || priorMeta?.schema_version !== '1.0.0' || !priorData || priorData.type !== 'contributes-to' || !oldTarget || oldTarget.tenant !== target.tenant || oldTarget.ledger !== target.ledger || oldTarget.id !== target.id)) throw new Error('Invalid contribution identity envelope');
    const id = prior?.id ?? `product-contribution:${createHash('sha256').update(JSON.stringify([from, target, 'contributes-to'])).digest('hex')}`;
    if (nodes.some((item) => item.payload.node_id === id)) throw new Error('Duplicate Organisation Goal reference');
    nodes.push({ kind: 'CreateNode', payload: { node_id: id, title: prior?.title ?? 'Product contribution', meta: { ...(priorMeta ?? {}), ledger_id: 'product', resource_type: 'product-contribution', schema_version: '1.0.0', data: { ...(priorData ?? {}), type: 'contributes-to', from, to: target, ...(!prior ? { provenance: { source: 'product-tree-exchange', reference } } : {}) } } } });
  }
  verifyLinkCount(product.source, (root.goals ?? []).length);
  for (const [goalOrder, goal] of (root.goals ?? []).entries()) {
    rejectUnsupported(goal, false);
    const g = envelope(goal.metadata, 'goal'); addMaterials(goal, g.source);
    addNode(goal.id, goal.name, 'goal', { ...g.data, outcome: goal.outcome, ...(goal.description ? { description: goal.description } : {}), snapshotMetadata: g.clean, snapshotOrder: goalOrder }, g.source);
    addLink('contains', root.id, goal.id, product.source);
    verifyLinkCount(g.source, (goal.jobs ?? []).length);
    for (const [jobOrder, job] of (goal.jobs ?? []).entries()) {
      rejectUnsupported(job, false);
      const j = envelope(job.metadata, 'job'); addMaterials(job, j.source);
      addNode(job.id, job.name, 'job', { ...j.data, jobToBeDone: job.jobToBeDone, snapshotMetadata: j.clean, snapshotOrder: jobOrder }, j.source);
      addLink('contains', goal.id, job.id, g.source);
      verifyLinkCount(j.source, (job.workItems ?? []).length);
      for (const [workOrder, work] of (job.workItems ?? []).entries()) {
        rejectUnsupported(work, true);
        const w = envelope(work.metadata, 'work-item'); addMaterials(work, w.source);
        workIds.add(work.id);
        addNode(work.id, work.name, 'work-item', { ...w.data, description: work.description, snapshotMetadata: w.clean, snapshotOrder: workOrder }, w.source);
        addLink('contains', job.id, work.id, j.source);
        verifyLinkCount(w.source, (work.relationships ?? []).length);
        for (const ref of work.relationships ?? []) pending.push({ from: work.id, to: ref.target, type: ref.type, envelope: w.source });
      }
    }
  }
  for (const ref of pending) {
    if (!workIds.has(ref.to) || ref.from === ref.to) throw new Error('Unresolved or self Work Item relationship');
    addLink(ref.type, ref.from, ref.to, ref.envelope);
  }
  return [...nodes, ...links, ...materials];
}
