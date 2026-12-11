import { z } from 'zod';
import type { DomainLedgerRegistry } from '../../core/ledgers/registry.js';
import { LedgerOperationError, type LedgerOperationContext } from '../../core/ledgers/contract.js';
import { productTreeSnapshotSchema } from './snapshot.js';

const authority = z.object({ tenant: z.string(), ledger: z.literal('product') });
const envelope = { authority, position: z.number().int().nonnegative().safe() };
const nodeView = z.object({ ...envelope, node: z.object({ node_id: z.string().min(1), title: z.string().min(1), meta: z.object({ ledger_id: z.literal('product'), resource_type: z.string(), data: z.record(z.string(), z.unknown()) }).passthrough() }) });
const relationView = z.object({ ...envelope, relationships: z.array(z.object({ link_id: z.string().min(1), from_node_id: z.string(), to_node_id: z.string(), type: z.string(), meta: z.record(z.string(), z.unknown()).optional() })) });
const materialView = z.object({ ...envelope, materials: z.array(z.object({ material_id: z.string().min(1), node_id: z.string(), content_ref: z.string().url(), media_type: z.string().nullable().optional(), byte_size: z.number().int().nonnegative().safe().nullable().optional(), hash: z.string().nullable().optional(), meta: z.object({ title: z.string().min(1), relationship: z.string().min(1).optional() }).passthrough() })) });
type Snapshot = z.infer<typeof productTreeSnapshotSchema>;
type TreeNode = { id: string; type: string; name: string; metadata: Record<string, unknown>; materials?: Array<{ title: string; url: string; relationship?: string }>; relationships?: Array<{ type: string; target: string }>; [key: string]: unknown };

// Reconstruct from authenticated authoritative history at one Product Ledger
// position. The returned position is not a Product or Product Tree Version.
export async function exportProductTree(registry: DomainLedgerRegistry, context: LedgerOperationContext, productId: string, atPosition?: number): Promise<{ position: number; snapshot: Snapshot; versionReferences: Array<{ id: string; type: string; title: string; data: Record<string, unknown>; nodeMetadata: Record<string, unknown>; relationshipId: string; relationshipMetadata: Record<string, unknown> }>; recordedSelections: Array<{ id: string; type: string; target: string; metadata: Record<string, unknown> }> }> {
  if (atPosition !== undefined && (!Number.isSafeInteger(atPosition) || atPosition < 0)) throw new Error('Invalid recorded position');
  const query = async (input: Record<string, string>) => {
    const result = await registry.route('product', 'read', input, context);
    if (!result.ok) throw new LedgerOperationError(result.error.code, 'Product source unavailable or restricted', result.error.ledgerId, result.error.retryable);
    return result.value;
  };
  const root = nodeView.parse(await query({ id: productId, ...(atPosition === undefined ? {} : { position: String(atPosition) }) }));
  const position = root.position;
  const check = (view: { authority: { tenant: string; ledger: string }; position: number }) => {
    if (view.authority.tenant !== context.tenantId || view.authority.ledger !== 'product' || view.position !== position) throw new Error('Product source identity or position mismatch');
  };
  check(root);
  const seen = new Set<string>();
  const versionReferences: Array<{ id: string; type: string; title: string; data: Record<string, unknown>; nodeMetadata: Record<string, unknown>; relationshipId: string; relationshipMetadata: Record<string, unknown> }> = [];
  const recordedSelections: Array<{ id: string; type: string; target: string; metadata: Record<string, unknown> }> = [];
  const dependencies: string[] = [];
  const workIds = new Set<string>();
  const hierarchy: Record<string, { next: string; field: string }> = { product: { next: 'goal', field: 'goals' }, goal: { next: 'job', field: 'jobs' }, job: { next: 'work-item', field: 'workItems' } };
  const visit = async (id: string, expected: string, existing?: z.infer<typeof nodeView>): Promise<TreeNode> => {
    if (seen.has(id) || seen.size >= 10000) throw new Error('Duplicate or oversized Product graph');
    seen.add(id);
    const n = existing ?? nodeView.parse(await query({ id, position: String(position) }));
    check(n);
    if (n.node.node_id !== id || n.node.meta.resource_type !== expected) throw new Error('Product node type or identity mismatch');
    const data = n.node.meta.data;
    const saved = data.snapshotMetadata;
    if (saved !== undefined && (typeof saved !== 'object' || saved === null || Array.isArray(saved))) throw new Error('Invalid source metadata');
    const metadata = { ...(saved as Record<string, unknown> | undefined) };
    if ('gardenLedger' in metadata) throw new Error('Reserved Product export metadata already exists');
    const rel = relationView.parse(await query({ from: id, position: String(position) }));
    const mats = materialView.parse(await query({ materialsFor: id, position: String(position) }));
    check(rel); check(mats);
    if (rel.relationships.some((r) => r.from_node_id !== id) || mats.materials.some((m) => m.node_id !== id)) throw new Error('Source returned unrelated facts');
    const versionLinks = rel.relationships.filter((r) => r.type === 'has-version');
    if (expected !== 'product' && versionLinks.length) throw new Error('Invalid Product version relationship');
    for (const link of versionLinks) {
      const version = nodeView.parse(await query({ id: link.to_node_id, position: String(position) })); check(version);
      if (version.node.node_id !== link.to_node_id || !['product-version', 'product-tree-version'].includes(version.node.meta.resource_type)) throw new Error('Invalid Product version reference');
      versionReferences.push({ id: version.node.node_id, type: version.node.meta.resource_type, title: version.node.title, data: version.node.meta.data, nodeMetadata: version.node.meta, relationshipId: link.link_id, relationshipMetadata: link.meta ?? {} });
    }
    const selectionLinks = rel.relationships.filter((r) => ['selected-product-version', 'selected-tree-version'].includes(r.type));
    if (expected !== 'product' && selectionLinks.length) throw new Error('Invalid Version selection');
    for (const link of selectionLinks) {
      const version = versionReferences.find((v) => v.id === link.to_node_id);
      const expectedType = link.type === 'selected-product-version' ? 'product-version' : 'product-tree-version';
      if (!version || version.type !== expectedType || recordedSelections.some((s) => s.type === link.type)) throw new Error('Invalid Version selection');
      recordedSelections.push({ id: link.link_id, type: link.type, target: link.to_node_id, metadata: link.meta ?? {} });
    }
    metadata.gardenLedger = { nodeMetadata: n.node.meta, relationships: rel.relationships.filter((r) => r.type !== 'has-version' && !['selected-product-version', 'selected-tree-version'].includes(r.type)).map((r) => ({ id: r.link_id, type: r.type, target: r.to_node_id, metadata: r.meta ?? {} })), materials: mats.materials.map((m) => ({ id: m.material_id, url: m.content_ref, metadata: m.meta, ...(m.media_type != null ? { mediaType: m.media_type } : {}), ...(m.byte_size != null ? { byteSize: m.byte_size } : {}), ...(m.hash != null ? { hash: m.hash } : {}) })) };
    const types: Record<string, string> = { product: 'Product', goal: 'Goal', job: 'Job', 'work-item': 'WorkItem' };
    const out: TreeNode = { id, type: types[expected]!, name: n.node.title, metadata };
    if (mats.materials.length) out.materials = mats.materials.map((m) => ({ url: m.content_ref, title: m.meta.title, ...(m.meta.relationship ? { relationship: m.meta.relationship } : {}) }));
    if (expected === 'product') { out.description = data.description; out.purpose = data.purpose; }
    if (expected === 'goal') { out.outcome = data.outcome; if (data.description !== undefined) out.description = data.description; }
    if (expected === 'job') out.jobToBeDone = data.jobToBeDone;
    if (expected === 'work-item') { out.description = data.description; workIds.add(id); }
    const structural = rel.relationships.filter((r) => r.type === 'contains');
    const others = rel.relationships.filter((r) => r.type !== 'contains' && r.type !== 'has-version' && !['selected-product-version', 'selected-tree-version'].includes(r.type));
    if (others.some((r) => expected !== 'work-item' || !['depends-on', 'supersedes'].includes(r.type))) throw new Error('Unsupported Product relationship');
    if (others.length) { out.relationships = others.map((r) => ({ type: r.type, target: r.to_node_id })); dependencies.push(...others.map((r) => r.to_node_id)); }
    const shape = hierarchy[expected];
    if (!shape && structural.length) throw new Error('Unexpected structural descendants');
    if (shape) {
      const children = await Promise.all(structural.map(async (r) => {
        const view = nodeView.parse(await query({ id: r.to_node_id, position: String(position) })); check(view);
        const order = view.node.meta.data.snapshotOrder;
        if (order !== undefined && (!Number.isSafeInteger(order) || Number(order) < 0)) throw new Error('Invalid snapshot order');
        return { view, order: order === undefined ? Number.MAX_SAFE_INTEGER : Number(order), link: r.link_id };
      }));
      children.sort((a, b) => a.order - b.order || a.link.localeCompare(b.link));
      out[shape.field] = [];
      for (const child of children) (out[shape.field] as TreeNode[]).push(await visit(child.view.node.node_id, shape.next, child.view));
    }
    return out;
  };
  const product = await visit(productId, 'product', root);
  if (dependencies.some((id) => !workIds.has(id))) throw new Error('Product relationship target unavailable');
  return { position, snapshot: productTreeSnapshotSchema.parse({ productTree: { standardVersion: '0.1', productId, product } }), versionReferences, recordedSelections };
}
