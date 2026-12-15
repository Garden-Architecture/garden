// Domain-provided semantics. A mapping is not authority: every resulting
// intent still goes through the target Ledger's planning and Gate boundaries.
export interface MappedNode { node_id: string; title: string; meta?: Record<string, unknown> | null }
export interface SemanticMapping {
  readonly id: string; // Stable and versioned; changes require a new identity.
  readonly field: string;
  supports(ledger: string, node: MappedNode): boolean;
  read(node: MappedNode): unknown;
  intent(node: MappedNode, desired: string): { kind: string; payload: Record<string, unknown> };
}
export const nodeTitleMapping: SemanticMapping = {
  id: 'garden.node.title.v1', field: 'title',
  supports: () => true,
  read: (node) => node.title,
  intent: (node, desired) => ({ kind: 'AmendNode', payload: { node_id: node.node_id, title: desired, meta: node.meta ?? {} } }),
};
