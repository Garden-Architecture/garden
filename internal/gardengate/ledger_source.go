package gardengate

import (
	"context"
	"fmt"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/store"
	"time"
)

// LedgerSources reads approval and authority facts from separately configured
// authoritative Kernel stores. Composition must authenticate and govern writes
// to both stores; this adapter grants no authority to create either record.
type LedgerSources struct {
	Decisions, People *store.PostgresStore
	TargetLedger      string
	Now               func() time.Time
}

func readNode(ctx context.Context, st *store.PostgresStore, id string) (*domain.Node, error) {
	if st == nil {
		return nil, fmt.Errorf("ledger unavailable")
	}
	position, err := st.ResolveAsOf(ctx, domain.AsOf{})
	if err != nil {
		return nil, err
	}
	tx, err := st.OpenTx(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	return tx.GetNode(ctx, id, position)
}
func text(m map[string]interface{}, key string) string { s, _ := m[key].(string); return s }
func (s LedgerSources) ResolveApproval(ctx context.Context, id string) (Approval, error) {
	n, err := readNode(ctx, s.Decisions, id)
	if err != nil {
		return Approval{}, err
	}
	m := n.Meta
	expiry, err := time.Parse(time.RFC3339Nano, text(m, "expires_at"))
	if err != nil {
		return Approval{}, fmt.Errorf("invalid approval expiry")
	}
	if text(m, "kind") != "plan-approval" {
		return Approval{}, fmt.Errorf("not an approval")
	}
	if s.TargetLedger != "" {
		if s.Now == nil || text(m, "target_ledger") != s.TargetLedger {
			return Approval{}, fmt.Errorf("approval scope mismatch")
		}
		configured, err := governance.ReadPolicy(ctx, s.People)
		if err != nil || (configured.RequireDistinctApproverExecutor && text(m, "approver") == text(m, "executor")) {
			return Approval{}, fmt.Errorf("governance policy denied")
		}
		ok, err := governance.CheckGrant(ctx, s.People, text(m, "approval_grant"), text(m, "approver"), "approve", s.TargetLedger, s.Now())
		if err != nil || !ok {
			return Approval{}, fmt.Errorf("approval authority unavailable or revoked")
		}
	}
	return Approval{ID: n.ID, PlanID: text(m, "plan_id"), PlanHash: text(m, "plan_hash"), Approver: text(m, "approver"), Executor: text(m, "executor"), AuthorityVersion: text(m, "authority_version"), ExpiresAt: expiry, Approved: text(m, "outcome") == "approved"}, nil
}
func (s LedgerSources) CheckExecution(ctx context.Context, actor, version string, _ domain.Plan) (bool, error) {
	if s.Now == nil {
		return false, fmt.Errorf("clock unavailable")
	}
	if s.TargetLedger != "" {
		return governance.CheckGrant(ctx, s.People, version, actor, "execute", s.TargetLedger, s.Now())
	}
	n, err := readNode(ctx, s.People, actor)
	if err != nil {
		return false, err
	}
	m := n.Meta
	if text(m, "kind") != "participant" || text(m, "status") != "active" || text(m, "authority_version") != version || text(m, "permission") != "execute" {
		return false, nil
	}
	if until := text(m, "expires_at"); until != "" {
		expiry, e := time.Parse(time.RFC3339Nano, until)
		if e != nil {
			return false, e
		}
		if !s.Now().Before(expiry) {
			return false, nil
		}
	}
	return true, nil
}
