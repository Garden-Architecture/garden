import type { SemanticMapping, MappedNode } from '../../core/runtime-store/semantic-mapping.js';

function productData(node: MappedNode): Record<string, unknown> {
  const meta = node.meta;
  if (!meta || meta.ledger_id !== 'product' || meta.resource_type !== 'product' || typeof meta.data !== 'object' || meta.data === null || Array.isArray(meta.data)) throw new Error('Product mapping unavailable');
  return meta.data as Record<string, unknown>;
}
// Product domain semantics remain outside the generic Runtime change tracker.
export const productDescriptionMapping: SemanticMapping = {
  id: 'garden.product.description.v1', field: 'description',
  supports: (ledger, node) => ledger === 'product' && node.meta?.resource_type === 'product',
  read: (node) => productData(node).description,
  intent: (node, desired) => ({ kind: 'AmendNode', payload: { node_id: node.node_id, title: node.title, meta: { ...node.meta, data: { ...productData(node), description: desired } } } }),
};
