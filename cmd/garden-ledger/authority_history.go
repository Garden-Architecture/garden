package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/store"
)

const authorityHistoryLimit = 100

// authorityHistoryLookup returns exact operation records for one managed
// Trusted Connection or one governed participant node. The SQL predicates
// inspect the change payloads rather than matching a broad text search, and
// the manager grant is rechecked at the same transaction position as the read.
func authorityHistoryLookup(adminStore *store.PostgresStore, tenant string, organisationAdmin bool, clock func() time.Time) func(context.Context, string, string, string) ([]domain.Operation, error) {
	return authorityHistoryLookupWithDecision(adminStore, tenant, organisationAdmin, false, clock)
}

func authorityHistoryConnectionTargetAllowed(target string, organisationAdmin, decisionAdmin bool) bool {
	return target == "product" || (organisationAdmin && target == "organisation") || (decisionAdmin && target == "decision")
}

func authorityHistoryManagerTargetAllowed(target string, organisationAdmin bool) bool {
	return target == "product" || (organisationAdmin && target == "organisation")
}

// authorityHistoryLookupWithDecision permits Decision Trusted Connection
// reconciliation only when Decision observation administration is explicitly
// enabled. Participant history remains governed by Product/Organisation
// manager authority because participant nodes are created under the Product
// manager grant.
func authorityHistoryLookupWithDecision(adminStore *store.PostgresStore, tenant string, organisationAdmin, decisionAdmin bool, clock func() time.Time) func(context.Context, string, string, string) ([]domain.Operation, error) {
	return func(ctx context.Context, managerID, nodeID, linkID string) ([]domain.Operation, error) {
		if adminStore == nil || tenant == "" || managerID == "" || nodeID == "" || clock == nil {
			return nil, fmt.Errorf("authority history denied")
		}
		connectionHistory := linkID != ""
		if connectionHistory {
			if !strings.HasPrefix(nodeID, "connection:") || linkID != "link:connection:"+strings.TrimPrefix(nodeID, "connection:") {
				return nil, fmt.Errorf("authority history denied")
			}
		} else if strings.HasPrefix(nodeID, "connection:") {
			return nil, fmt.Errorf("authority history denied")
		}
		result := make([]domain.Operation, 0)
		err := adminStore.InWriteTransaction(ctx, func(locked context.Context) error {
			actor, ok := auth.FromContext(locked)
			if !ok {
				return fmt.Errorf("authority denied")
			}
			position, e := adminStore.ResolveAsOf(locked, domain.AsOf{})
			if e != nil {
				return e
			}
			tx, e := adminStore.OpenTx(locked)
			if e != nil {
				return e
			}
			defer tx.Rollback()
			n, e := tx.GetNode(locked, nodeID, position)
			if e != nil || n == nil {
				return fmt.Errorf("authority denied")
			}
			kind, _ := n.Meta["kind"].(string)
			var seqs []int64
			if connectionHistory {
				target, _ := n.Meta["target_ledger"].(string)
				if kind != "trusted-connection" || n.Meta["tenant"] != tenant || !authorityHistoryConnectionTargetAllowed(target, organisationAdmin, decisionAdmin) {
					return fmt.Errorf("authority denied")
				}
				allowed, e := governance.CheckGrant(locked, adminStore, managerID, actor.Participant, "manage", target, clock())
				if e != nil || !allowed {
					return fmt.Errorf("authority denied")
				}
				seqs, e = authorityHistorySequences(locked, store.Connection(locked, adminStore.DB()), `
					SELECT op.seq
					FROM operations op
					WHERE jsonb_array_length(op.changes_json) = 2
					AND (
						SELECT count(*) FROM jsonb_array_elements(op.changes_json) AS n(change)
						WHERE n.change->>'kind' IN ('CreateNode', 'AmendNode')
						AND n.change->'payload'->>'node_id' = $1
					) = 1
					AND (
						SELECT count(*) FROM jsonb_array_elements(op.changes_json) AS l(change)
						WHERE l.change->>'kind' IN ('CreateLink', 'RetireLink')
						AND l.change->'payload'->>'link_id' = $2
					) = 1
					ORDER BY op.seq DESC
					LIMIT $3`, nodeID, linkID, authorityHistoryLimit+1)
				if e != nil {
					return e
				}
			} else {
				if kind != "participant" || n.Meta["tenant"] != tenant {
					return fmt.Errorf("authority denied")
				}
				granting, _ := n.Meta["granting_authority"].(string)
				managing, _ := n.Meta["management_authority"].(string)
				if managerID != granting && managerID != managing {
					return fmt.Errorf("authority denied")
				}
				managerNode, e := tx.GetNode(locked, managerID, position)
				if e != nil || managerNode == nil {
					return fmt.Errorf("authority denied")
				}
				managerKind, _ := managerNode.Meta["kind"].(string)
				managerPermission, _ := managerNode.Meta["permission"].(string)
				target, _ := managerNode.Meta["target_ledger"].(string)
				if managerKind != "authority-grant" || managerPermission != "manage" || !authorityHistoryManagerTargetAllowed(target, organisationAdmin) {
					return fmt.Errorf("authority denied")
				}
				allowed, e := governance.CheckGrant(locked, adminStore, managerID, actor.Participant, "manage", target, clock())
				if e != nil || !allowed {
					return fmt.Errorf("authority denied")
				}
				seqs, e = authorityHistorySequences(locked, store.Connection(locked, adminStore.DB()), `
					SELECT op.seq
					FROM operations op
					WHERE jsonb_array_length(op.changes_json) = 1
					AND op.changes_json->0->>'kind' IN ('CreateNode', 'AmendNode')
					AND op.changes_json->0->'payload'->>'node_id' = $1
					AND op.changes_json->0->'payload'->'meta'->>'kind' = 'participant'
					AND op.changes_json->0->'payload'->'meta'->>'tenant' = $2
					ORDER BY op.seq DESC
					LIMIT $3`, nodeID, tenant, authorityHistoryLimit+1)
				if e != nil {
					return e
				}
			}
			if len(seqs) > authorityHistoryLimit {
				return fmt.Errorf("authority history too large")
			}
			for _, seq := range seqs {
				op, e := tx.GetOperation(locked, seq)
				if e != nil || op == nil {
					return fmt.Errorf("authority history unavailable")
				}
				result = append(result, *op)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		return result, nil
	}
}

func authorityHistorySequences(ctx context.Context, conn store.SQLRunner, query string, args ...interface{}) ([]int64, error) {
	rows, err := conn.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seqs := make([]int64, 0)
	for rows.Next() {
		var seq int64
		if err = rows.Scan(&seq); err != nil {
			return nil, err
		}
		seqs = append(seqs, seq)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return seqs, nil
}
