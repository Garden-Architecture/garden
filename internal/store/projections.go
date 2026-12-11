// Modified from the Content Ledger source; see docs/provenance/content-ledger.md.

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"garden.local/architecture/internal/domain"
)

// ErrEntityNotVisible distinguishes an absent or retired historical entity
// from a storage failure without treating absence as an authoritative change.
var ErrEntityNotVisible = errors.New("entity not visible")
var errNotVisible = ErrEntityNotVisible

// Helper function to check if a row is visible at a given seq
func isVisibleAtSeq(createdSeq, retiredSeq sql.NullInt64, asofSeq int64) bool {
	if createdSeq.Int64 > asofSeq {
		return false
	}
	if retiredSeq.Valid && retiredSeq.Int64 <= asofSeq {
		return false
	}
	return true
}

// ===== Nodes =====

// CreateNode creates a node in the projection table
func (t *PostgresTx) CreateNode(ctx context.Context, node domain.Node, seq int64) error {
	metaJSON, err := json.Marshal(node.Meta)
	if err != nil {
		return fmt.Errorf("failed to marshal meta: %w", err)
	}

	_, err = t.tx.ExecContext(ctx,
		`INSERT INTO nodes (node_id, title, meta_json, created_seq)
		 VALUES ($1, $2, $3, $4)
`,
		node.ID, node.Title, metaJSON, seq,
	)
	if err != nil {
		return fmt.Errorf("failed to insert node: %w", err)
	}
	return nil
}

// GetNode retrieves a node by ID at a given sequence
func (t *PostgresTx) GetNode(ctx context.Context, nodeID string, asofSeq int64) (*domain.Node, error) {
	changes, err := t.entityChanges(ctx, "node_id", nodeID, asofSeq)
	if err != nil {
		return nil, err
	}
	var node *domain.Node
	active := false
	for _, ch := range changes {
		switch ch.Kind {
		case domain.ChangeCreateNode, domain.ChangeAmendNode:
			if ch.Kind == domain.ChangeAmendNode && !active {
				return nil, fmt.Errorf("invalid node history")
			}
			node = &domain.Node{ID: nodeID, Title: historyString(ch.Payload, "title"), Meta: historyMap(ch.Payload, "meta")}
			active = true
		case domain.ChangeRetireNode:
			active = false
		}
	}
	if node == nil || !active {
		return nil, fmt.Errorf("node not visible at seq %d: %w", asofSeq, errNotVisible)
	}
	return node, nil
}

// RetireNode retires a node by setting retired_seq
func (t *PostgresTx) RetireNode(ctx context.Context, nodeID string, seq int64) error {
	result, err := t.tx.ExecContext(ctx,
		`UPDATE nodes SET retired_seq = $1 WHERE node_id = $2 AND retired_seq IS NULL`,
		seq, nodeID,
	)
	return requireOne(result, err)
}

// ===== Links =====

// CreateLink creates a link in the projection table
func (t *PostgresTx) CreateLink(ctx context.Context, link domain.Link, seq int64) error {
	metaJSON, err := json.Marshal(link.Meta)
	if err != nil {
		return fmt.Errorf("failed to marshal meta: %w", err)
	}

	_, err = t.tx.ExecContext(ctx,
		`INSERT INTO links (link_id, from_node_id, to_node_id, type, namespace_id, meta_json, created_seq)
		 VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		link.ID, link.FromNodeID, link.ToNodeID, link.Type, link.NamespaceID, metaJSON, seq,
	)
	if err != nil {
		return fmt.Errorf("failed to insert link: %w", err)
	}
	return nil
}

// GetLink retrieves a link by ID at a given sequence
func (t *PostgresTx) GetLink(ctx context.Context, linkID string, asofSeq int64) (*domain.Link, error) {
	changes, err := t.entityChanges(ctx, "link_id", linkID, asofSeq)
	if err != nil {
		return nil, err
	}
	var link *domain.Link
	active := false
	for _, ch := range changes {
		switch ch.Kind {
		case domain.ChangeCreateLink, domain.ChangeAmendLink:
			if ch.Kind == domain.ChangeAmendLink && !active {
				return nil, fmt.Errorf("invalid relationship history")
			}
			link = &domain.Link{ID: linkID, FromNodeID: historyString(ch.Payload, "from_node_id"), ToNodeID: historyString(ch.Payload, "to_node_id"), Type: historyString(ch.Payload, "type"), NamespaceID: ch.NamespaceID, Meta: historyMap(ch.Payload, "meta")}
			active = true
		case domain.ChangeRetireLink:
			active = false
		case domain.ChangeRestoreLink:
			if link == nil || active {
				return nil, fmt.Errorf("invalid relationship restoration")
			}
			active = true
		}
	}
	if link == nil || !active {
		return nil, fmt.Errorf("%w at seq %d", errNotVisible, asofSeq)
	}
	return link, nil
}

// GetLinksFrom retrieves links from a node at a given sequence
func (t *PostgresTx) GetLinksFrom(ctx context.Context, nodeID string, namespaceID *string, linkType *string, asofSeq int64) ([]domain.Link, error) {
	return t.linksAt(ctx, nodeID, namespaceID, linkType, asofSeq, true)
}
func (t *PostgresTx) GetLinksTo(ctx context.Context, nodeID string, namespaceID *string, linkType *string, asofSeq int64) ([]domain.Link, error) {
	return t.linksAt(ctx, nodeID, namespaceID, linkType, asofSeq, false)
}
func (t *PostgresTx) linksAt(ctx context.Context, nodeID string, namespaceID *string, linkType *string, position int64, from bool) ([]domain.Link, error) {
	rows, err := t.tx.QueryContext(ctx, `SELECT DISTINCT change->'payload'->>'link_id' FROM operations, LATERAL jsonb_array_elements(changes_json) AS c(change) WHERE seq <= $1 AND change->>'kind' = 'CreateLink'`, position)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	var links []domain.Link
	for _, id := range ids {
		l, e := t.GetLink(ctx, id, position)
		if errors.Is(e, errNotVisible) {
			continue
		}
		if e != nil {
			return nil, e
		}
		if from && l.FromNodeID != nodeID || !from && l.ToNodeID != nodeID {
			continue
		}
		if namespaceID != nil && (l.NamespaceID == nil || *l.NamespaceID != *namespaceID) {
			continue
		}
		if linkType != nil && l.Type != *linkType {
			continue
		}
		links = append(links, *l)
	}
	return links, nil
}

// RetireLink retires the current relationship projection.
func (t *PostgresTx) RetireLink(ctx context.Context, linkID string, seq int64) error {
	result, err := t.tx.ExecContext(ctx,
		`UPDATE links SET retired_seq = $1 WHERE link_id = $2 AND retired_seq IS NULL`,
		seq, linkID,
	)
	return requireOne(result, err)
}

// ===== Materials =====

// CreateMaterial creates a material in the projection table
func (t *PostgresTx) CreateMaterial(ctx context.Context, material domain.Material, seq int64) error {
	metaJSON, err := json.Marshal(material.Meta)
	if err != nil {
		return fmt.Errorf("failed to marshal meta: %w", err)
	}

	_, err = t.tx.ExecContext(ctx,
		`INSERT INTO materials (material_id, node_id, content_ref, media_type, byte_size, hash, meta_json, created_seq)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		material.ID, material.NodeID, material.ContentRef, material.MediaType, material.ByteSize, material.Hash, metaJSON, seq,
	)
	if err != nil {
		return fmt.Errorf("failed to insert material: %w", err)
	}
	return nil
}

// GetMaterial retrieves a material by ID at a given sequence
func materialFromHistory(ch domain.Change) (*domain.Material, error) {
	raw, err := json.Marshal(ch.Payload)
	if err != nil {
		return nil, err
	}
	var material domain.Material
	if err = json.Unmarshal(raw, &material); err != nil {
		return nil, err
	}
	return &material, nil
}
func (t *PostgresTx) GetMaterial(ctx context.Context, id string, position int64) (*domain.Material, error) {
	changes, err := t.entityChanges(ctx, "material_id", id, position)
	if err != nil {
		return nil, err
	}
	var material *domain.Material
	active := false
	for _, ch := range changes {
		switch ch.Kind {
		case domain.ChangeCreateMaterial, domain.ChangeAmendMaterial:
			if ch.Kind == domain.ChangeAmendMaterial && !active {
				return nil, fmt.Errorf("invalid material history")
			}
			material, err = materialFromHistory(ch)
			if err != nil {
				return nil, err
			}
			active = true
		case domain.ChangeRetireMaterial:
			active = false
		case domain.ChangeRestoreMaterial:
			if material == nil || active {
				return nil, fmt.Errorf("invalid material restoration")
			}
			active = true
		}
	}
	if material == nil || !active {
		return nil, fmt.Errorf("%w at seq %d", errNotVisible, position)
	}
	return material, nil
}
func (t *PostgresTx) GetMaterialsForNode(ctx context.Context, nodeID string, position int64) ([]domain.Material, error) {
	rows, err := t.tx.QueryContext(ctx, `SELECT DISTINCT change->'payload'->>'material_id' FROM operations, LATERAL jsonb_array_elements(changes_json) AS c(change) WHERE seq <= $1 AND change->>'kind'='CreateMaterial'`, position)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	var result []domain.Material
	for _, id := range ids {
		m, e := t.GetMaterial(ctx, id, position)
		if errors.Is(e, errNotVisible) {
			continue
		}
		if e != nil {
			return nil, e
		}
		if m.NodeID == nodeID {
			result = append(result, *m)
		}
	}
	return result, nil
}

// RetireMaterial retires a material by setting retired_seq
func (t *PostgresTx) RetireMaterial(ctx context.Context, id string, seq int64) error {
	r, err := t.tx.ExecContext(ctx, `UPDATE materials SET retired_seq=$1 WHERE material_id=$2 AND retired_seq IS NULL`, seq, id)
	return requireOne(r, err)
}
func (t *PostgresTx) AmendMaterial(ctx context.Context, m domain.Material) error {
	b, err := json.Marshal(m.Meta)
	if err != nil {
		return err
	}
	r, err := t.tx.ExecContext(ctx, `UPDATE materials SET node_id=$1,content_ref=$2,media_type=$3,byte_size=$4,hash=$5,meta_json=$6 WHERE material_id=$7 AND retired_seq IS NULL`, m.NodeID, m.ContentRef, m.MediaType, m.ByteSize, m.Hash, b, m.ID)
	return requireOne(r, err)
}
func (t *PostgresTx) RestoreMaterial(ctx context.Context, id string) error {
	r, err := t.tx.ExecContext(ctx, `UPDATE materials SET retired_seq=NULL WHERE material_id=$1 AND retired_seq IS NOT NULL`, id)
	return requireOne(r, err)
}

// ===== Role Assignments =====

// CreateRoleAssignment creates a role assignment in the projection table
func (t *PostgresTx) CreateRoleAssignment(ctx context.Context, role domain.RoleAssignment, seq int64) error {
	metaJSON, err := json.Marshal(role.Meta)
	if err != nil {
		return fmt.Errorf("failed to marshal meta: %w", err)
	}

	_, err = t.tx.ExecContext(ctx,
		`INSERT INTO role_assignments (role_assignment_id, node_id, namespace_id, role, meta_json, created_seq)
		 VALUES ($1, $2, $3, $4, $5, $6)`,
		role.ID, role.NodeID, role.NamespaceID, role.Role, metaJSON, seq,
	)
	if err != nil {
		return fmt.Errorf("failed to insert role assignment: %w", err)
	}
	return nil
}

// GetRoleAssignments retrieves role assignments for a node in a namespace at a given sequence
func (t *PostgresTx) GetRoleAssignments(ctx context.Context, nodeID string, namespaceID string, asofSeq int64) ([]domain.RoleAssignment, error) {
	rows, err := t.tx.QueryContext(ctx,
		`SELECT role_assignment_id, node_id, namespace_id, role, meta_json, created_seq, retired_seq
		 FROM role_assignments
		 WHERE node_id = $1 AND namespace_id = $2
		   AND created_seq <= $3
		   AND (retired_seq IS NULL OR retired_seq > $3)`,
		nodeID, namespaceID, asofSeq,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to query role assignments: %w", err)
	}
	defer rows.Close()

	var roles []domain.RoleAssignment
	for rows.Next() {
		var role domain.RoleAssignment
		var metaJSON []byte
		var createdSeq, retiredSeq sql.NullInt64

		if err := rows.Scan(&role.ID, &role.NodeID, &role.NamespaceID, &role.Role, &metaJSON, &createdSeq, &retiredSeq); err != nil {
			return nil, fmt.Errorf("failed to scan role assignment: %w", err)
		}

		if err := json.Unmarshal(metaJSON, &role.Meta); err != nil {
			role.Meta = make(map[string]interface{})
		}

		roles = append(roles, role)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating role assignments: %w", err)
	}

	return roles, nil
}

// RetireRoleAssignment retires a role assignment by setting retired_seq
func (t *PostgresTx) RetireRoleAssignment(ctx context.Context, roleAssignmentID string, seq int64) error {
	_, err := t.tx.ExecContext(ctx,
		`UPDATE role_assignments SET retired_seq = $1 WHERE role_assignment_id = $2 AND retired_seq IS NULL`,
		seq, roleAssignmentID,
	)
	if err != nil {
		return fmt.Errorf("failed to retire role assignment: %w", err)
	}
	return nil
}

// ListNamespaceIDsWithNodes returns distinct namespace_ids that have at least one role assignment visible at asofSeq.
func (t *PostgresTx) ListNamespaceIDsWithNodes(ctx context.Context, asofSeq int64) ([]string, error) {
	rows, err := t.tx.QueryContext(ctx,
		`SELECT DISTINCT namespace_id FROM role_assignments
		 WHERE created_seq <= $1 AND (retired_seq IS NULL OR retired_seq > $1)
		 ORDER BY namespace_id`,
		asofSeq,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to list namespaces: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var ns string
		if err := rows.Scan(&ns); err != nil {
			return nil, err
		}
		out = append(out, ns)
	}
	return out, rows.Err()
}

// GetNamespaceRoot returns a root node for the namespace: one with no incoming CONTAINS link.
// Prefers a node with role *.Domain. Returns nodeID, title, role.
func (t *PostgresTx) GetNamespaceRoot(ctx context.Context, namespaceID string, asofSeq int64) (nodeID, title, role string, err error) {
	// Nodes that have a role in this namespace
	rows, err := t.tx.QueryContext(ctx,
		`SELECT DISTINCT r.node_id, r.role FROM role_assignments r
		 WHERE r.namespace_id = $1 AND r.created_seq <= $2 AND (r.retired_seq IS NULL OR r.retired_seq > $2)`,
		namespaceID, asofSeq,
	)
	if err != nil {
		return "", "", "", fmt.Errorf("failed to list nodes in namespace: %w", err)
	}
	defer rows.Close()
	nodeRoles := make(map[string][]string)
	for rows.Next() {
		var nid, r string
		if err := rows.Scan(&nid, &r); err != nil {
			return "", "", "", err
		}
		nodeRoles[nid] = append(nodeRoles[nid], r)
	}
	if err := rows.Err(); err != nil {
		return "", "", "", err
	}
	// to_node_ids that have an incoming CONTAINS in this namespace
	rows2, err := t.tx.QueryContext(ctx,
		`SELECT to_node_id FROM links
		 WHERE namespace_id = $1 AND type = 'CONTAINS' AND created_seq <= $2 AND (retired_seq IS NULL OR retired_seq > $2)`,
		namespaceID, asofSeq,
	)
	if err != nil {
		return "", "", "", fmt.Errorf("failed to list contains links: %w", err)
	}
	defer rows2.Close()
	hasIncoming := make(map[string]bool)
	for rows2.Next() {
		var to string
		if err := rows2.Scan(&to); err != nil {
			return "", "", "", err
		}
		hasIncoming[to] = true
	}
	if err := rows2.Err(); err != nil {
		return "", "", "", err
	}
	// Roots = nodes in namespace with no incoming CONTAINS
	type rootInfo struct{ nodeID, role string }
	var roots []rootInfo
	for nid, roles := range nodeRoles {
		if hasIncoming[nid] {
			continue
		}
		for _, r := range roles {
			roots = append(roots, rootInfo{nid, r})
			break
		}
	}
	if len(roots) == 0 {
		return "", "", "", fmt.Errorf("no root node in namespace %s", namespaceID)
	}
	// Prefer role *.Domain
	var chosenNodeID, chosenRole string
	for _, r := range roots {
		if strings.HasSuffix(r.role, ".Domain") {
			chosenNodeID, chosenRole = r.nodeID, r.role
			break
		}
	}
	if chosenNodeID == "" {
		chosenNodeID, chosenRole = roots[0].nodeID, roots[0].role
	}
	// Get node title
	var nodeTitle string
	err = t.tx.QueryRowContext(ctx,
		`SELECT title FROM nodes WHERE node_id = $1 AND created_seq <= $2 AND (retired_seq IS NULL OR retired_seq > $2)`,
		chosenNodeID, asofSeq,
	).Scan(&nodeTitle)
	if err != nil {
		if err == sql.ErrNoRows {
			return "", "", "", fmt.Errorf("root node not visible: %s", chosenNodeID)
		}
		return "", "", "", err
	}
	return chosenNodeID, nodeTitle, chosenRole, nil
}

// AmendNode changes a rebuildable projection; the operation records its full value.
func (t *PostgresTx) AmendNode(ctx context.Context, node domain.Node) error {
	b, err := json.Marshal(node.Meta)
	if err != nil {
		return err
	}
	result, err := t.tx.ExecContext(ctx, `UPDATE nodes SET title=$1, meta_json=$2 WHERE node_id=$3 AND retired_seq IS NULL`, node.Title, b, node.ID)
	return requireOne(result, err)
}

func (t *PostgresTx) AmendLink(ctx context.Context, link domain.Link) error {
	b, err := json.Marshal(link.Meta)
	if err != nil {
		return err
	}
	result, err := t.tx.ExecContext(ctx, `UPDATE links SET from_node_id=$1,to_node_id=$2,type=$3,namespace_id=$4,meta_json=$5 WHERE link_id=$6 AND retired_seq IS NULL`, link.FromNodeID, link.ToNodeID, link.Type, link.NamespaceID, b, link.ID)
	return requireOne(result, err)
}
func (t *PostgresTx) RestoreLink(ctx context.Context, id string) error {
	result, err := t.tx.ExecContext(ctx, `UPDATE links SET retired_seq=NULL WHERE link_id=$1 AND retired_seq IS NOT NULL`, id)
	return requireOne(result, err)
}
func requireOne(r sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := r.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("entity not found or invalid lifecycle state")
	}
	return nil
}

// entityChanges reconstructs values solely from the authoritative operation log.
func (t *PostgresTx) entityChanges(ctx context.Context, field, id string, position int64) ([]domain.Change, error) {
	rows, err := t.tx.QueryContext(ctx, `SELECT change FROM operations, LATERAL jsonb_array_elements(changes_json) WITH ORDINALITY AS c(change, ord) WHERE seq <= $1 AND change->'payload'->>$2=$3 ORDER BY seq,ord`, position, field, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []domain.Change
	for rows.Next() {
		var raw []byte
		var ch domain.Change
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &ch); err != nil {
			return nil, err
		}
		result = append(result, ch)
	}
	return result, rows.Err()
}
func historyString(m map[string]interface{}, key string) string { s, _ := m[key].(string); return s }
func historyMap(m map[string]interface{}, key string) map[string]interface{} {
	v, _ := m[key].(map[string]interface{})
	if v == nil {
		return map[string]interface{}{}
	}
	return v
}

// ActiveGraph is read after integrity verification and proposed changes, within
// the same writer transaction. It is not an authoritative historical read.
func (t *PostgresTx) ActiveGraph(ctx context.Context) ([]domain.Node, []domain.Link, error) {
	rows, err := t.tx.QueryContext(ctx, `SELECT node_id, title, meta_json FROM nodes WHERE retired_seq IS NULL ORDER BY node_id`)
	if err != nil {
		return nil, nil, err
	}
	var nodes []domain.Node
	for rows.Next() {
		var n domain.Node
		var meta []byte
		if err = rows.Scan(&n.ID, &n.Title, &meta); err != nil {
			rows.Close()
			return nil, nil, err
		}
		if err = json.Unmarshal(meta, &n.Meta); err != nil {
			rows.Close()
			return nil, nil, err
		}
		nodes = append(nodes, n)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, nil, err
	}
	rows.Close()
	rows, err = t.tx.QueryContext(ctx, `SELECT link_id, from_node_id, to_node_id, type, namespace_id, meta_json FROM links WHERE retired_seq IS NULL ORDER BY link_id`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var links []domain.Link
	for rows.Next() {
		var l domain.Link
		var ns sql.NullString
		var meta []byte
		if err = rows.Scan(&l.ID, &l.FromNodeID, &l.ToNodeID, &l.Type, &ns, &meta); err != nil {
			return nil, nil, err
		}
		if ns.Valid {
			l.NamespaceID = &ns.String
		}
		if err = json.Unmarshal(meta, &l.Meta); err != nil {
			return nil, nil, err
		}
		links = append(links, l)
	}
	return nodes, links, rows.Err()
}

// ActiveMaterials returns the transaction's current Material projections.
func (t *PostgresTx) ActiveMaterials(ctx context.Context) ([]domain.Material, error) {
	rows, err := t.tx.QueryContext(ctx, `SELECT material_id, node_id, content_ref, media_type, byte_size, hash, meta_json FROM materials WHERE retired_seq IS NULL ORDER BY material_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var materials []domain.Material
	for rows.Next() {
		var m domain.Material
		var hash sql.NullString
		var meta []byte
		if err := rows.Scan(&m.ID, &m.NodeID, &m.ContentRef, &m.MediaType, &m.ByteSize, &hash, &meta); err != nil {
			return nil, err
		}
		if hash.Valid {
			m.Hash = &hash.String
		}
		if err := json.Unmarshal(meta, &m.Meta); err != nil {
			return nil, err
		}
		materials = append(materials, m)
	}
	return materials, rows.Err()
}
