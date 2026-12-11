# 0014: Recorded position and effective time for grants

Status: experimental, 27 November 2026.

A scoped grant query accepts an authoritative People Ledger position and a separate effective instant. It reconstructs the grant from operation history at that position, then evaluates its configured effective interval and any recorded revocation time. Thus a revocation not yet recorded at the selected position does not affect that historical knowledge, while a known revocation does not invalidate an earlier effective instant. Future positions and unknown grants are errors, not evidence of absence. The normal Gate path uses the latest recorded position and current effective time.

This is a bounded People-authority query, not general bitemporal Kernel support. It does not implement historical corrections of arbitrary Nodes or Relationships, independently versioned policies, wall-clock knowledge query guarantees after clock discontinuities, backdated revocation workflows, or temporal working sets/Coherence. Ledger identity remains physically separated by test schemas rather than enforced as an authority-qualified shared Kernel identity. Gate authority checks across independent servers remain non-atomic. No F1 temporal conformance is claimed.
