// Modified from the Content Ledger source; see docs/provenance/content-ledger.md.

package store

import (
	"context"

	"garden.local/architecture/internal/domain"
)

// Store provides database operations
type Store interface {
	InWriteTransaction(ctx context.Context, work func(context.Context) error) error
	// VerifyProjections checks derived state against history before planning.
	VerifyProjections(ctx context.Context) error

	// OpenTx opens a new transaction
	OpenTx(ctx context.Context) (Tx, error)

	// GetNextSeq returns the next sequence number (outside of transaction)
	GetNextSeq(ctx context.Context) (int64, error)

	// ResolveAsOf resolves an AsOf to a sequence number
	// If AsOf has a seq, returns it directly
	// If AsOf has a time, queries operations table for latest seq at/before that time
	ResolveAsOf(ctx context.Context, asof domain.AsOf) (int64, error)
	GetNodeProjectionSeq(ctx context.Context, nodeID string) (int64, error)
	GetLinkProjectionSeq(ctx context.Context, linkID string) (int64, error)

	// GetActivePolicySet retrieves the active policy set for a namespace (outside transaction)
	GetActivePolicySet(ctx context.Context, namespaceID string) (*domain.PolicySet, error)

	// Namespaces
	CreateNamespace(ctx context.Context, namespace domain.Namespace) error
}

// Tx represents a database transaction
type Tx interface {
	// RequiredValidator returns the immutable domain binding, or an empty ID for legacy unbound Ledgers.
	RequiredValidator(ctx context.Context) (string, error)

	// VerifyGraphProjections rejects graph state inconsistent with authoritative history.
	VerifyGraphProjections(ctx context.Context) error

	// Commit commits the transaction
	Commit() error

	// Rollback rolls back the transaction
	Rollback() error

	// Operations
	AppendOperation(ctx context.Context, op *domain.Operation) error
	GetOperation(ctx context.Context, seq int64) (*domain.Operation, error)
	GetOperationsForTarget(ctx context.Context, target string, limit int, beforeSeq int64) ([]domain.Operation, error)

	// ActiveGraph returns the current graph within the caller's transaction.
	ActiveGraph(ctx context.Context) ([]domain.Node, []domain.Link, error)
	ActiveMaterials(ctx context.Context) ([]domain.Material, error)

	// Nodes
	AmendNode(ctx context.Context, node domain.Node) error
	AmendLink(ctx context.Context, link domain.Link) error
	RestoreLink(ctx context.Context, linkID string) error
	CreateNode(ctx context.Context, node domain.Node, seq int64) error
	GetNode(ctx context.Context, nodeID string, asofSeq int64) (*domain.Node, error)
	RetireNode(ctx context.Context, nodeID string, seq int64) error

	// Links
	CreateLink(ctx context.Context, link domain.Link, seq int64) error
	GetLink(ctx context.Context, linkID string, asofSeq int64) (*domain.Link, error)
	GetLinksFrom(ctx context.Context, fromNodeID string, namespaceID *string, linkType *string, asofSeq int64) ([]domain.Link, error)
	GetLinksTo(ctx context.Context, toNodeID string, namespaceID *string, linkType *string, asofSeq int64) ([]domain.Link, error)
	RetireLink(ctx context.Context, linkID string, seq int64) error

	// Materials
	AmendMaterial(ctx context.Context, material domain.Material) error
	RestoreMaterial(ctx context.Context, materialID string) error
	CreateMaterial(ctx context.Context, material domain.Material, seq int64) error
	GetMaterial(ctx context.Context, materialID string, asofSeq int64) (*domain.Material, error)
	GetMaterialsForNode(ctx context.Context, nodeID string, asofSeq int64) ([]domain.Material, error)
	RetireMaterial(ctx context.Context, materialID string, seq int64) error

	// Role Assignments
	CreateRoleAssignment(ctx context.Context, role domain.RoleAssignment, seq int64) error
	GetRoleAssignments(ctx context.Context, nodeID string, namespaceID string, asofSeq int64) ([]domain.RoleAssignment, error)
	RetireRoleAssignment(ctx context.Context, roleAssignmentID string, seq int64) error

	// Plans
	StorePlan(ctx context.Context, plan domain.Plan, policyHash string) error
	GetPlan(ctx context.Context, planID string) (*domain.Plan, error)
	IsPlanApplied(ctx context.Context, planID string) (bool, error)
	GetAppliedOperation(ctx context.Context, planID string) (*domain.Operation, error)
	MarkPlanApplied(ctx context.Context, planID string, opID string, seq int64) error

	// Policy Sets
	GetActivePolicySet(ctx context.Context, namespaceID string) (*domain.PolicySet, error)
	StorePolicySet(ctx context.Context, policySet domain.PolicySet, seq int64) error

	// Namespace listing (for UI)
	ListNamespaceIDsWithNodes(ctx context.Context, asofSeq int64) ([]string, error)
	GetNamespaceRoot(ctx context.Context, namespaceID string, asofSeq int64) (nodeID, title, role string, err error)
}
