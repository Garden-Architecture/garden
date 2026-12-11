package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"garden.local/architecture/internal/domain"
	"github.com/lib/pq"
)

// RebuildGraphProjections restores node, relationship, material and role projections
// from operations. Policy and other projection types are untouched. The writer lock prevents
// applying a plan during reconstruction, and failures roll the rebuild back.
func (s *PostgresStore) RebuildGraphProjections(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(834197260)`); err != nil {
		return err
	}
	if err := rebuildGraphProjections(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// rebuildGraphProjections runs inside the already locked transaction.
func rebuildGraphProjections(ctx context.Context, tx *sql.Tx) error {
	var err error
	type nodeState struct {
		node    domain.Node
		created int64
		retired *int64
	}
	type linkState struct {
		link    domain.Link
		created int64
		retired *int64
	}
	type materialState struct {
		material domain.Material
		created  int64
		retired  *int64
	}
	type roleState struct {
		role    domain.RoleAssignment
		created int64
		retired *int64
	}
	materials := map[string]materialState{}
	roles := map[string]roleState{}
	nodes := map[string]nodeState{}
	links := map[string]linkState{}
	rows, err := tx.QueryContext(ctx, `SELECT seq,changes_json FROM operations ORDER BY seq`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var seq int64
		var raw []byte
		var changes []domain.Change
		if err = rows.Scan(&seq, &raw); err != nil {
			rows.Close()
			return err
		}
		if err = json.Unmarshal(raw, &changes); err != nil {
			rows.Close()
			return err
		}
		for _, ch := range changes {
			switch ch.Kind {
			case domain.ChangeCreateNode, domain.ChangeAmendNode:
				id := historyString(ch.Payload, "node_id")
				v, exists := nodes[id]
				if id == "" || (ch.Kind == domain.ChangeCreateNode && exists) || (ch.Kind == domain.ChangeAmendNode && (!exists || v.retired != nil)) {
					rows.Close()
					return fmt.Errorf("invalid node history at %d", seq)
				}
				if !exists {
					v.created = seq
				}
				v.node = domain.Node{ID: id, Title: historyString(ch.Payload, "title"), Meta: historyMap(ch.Payload, "meta")}
				nodes[id] = v
			case domain.ChangeRetireNode:
				id := historyString(ch.Payload, "node_id")
				v, exists := nodes[id]
				if !exists || v.retired != nil {
					rows.Close()
					return fmt.Errorf("invalid node retirement at %d", seq)
				}
				s := seq
				v.retired = &s
				nodes[id] = v
			case domain.ChangeCreateLink, domain.ChangeAmendLink:
				id := historyString(ch.Payload, "link_id")
				v, exists := links[id]
				if id == "" || (ch.Kind == domain.ChangeCreateLink && exists) || (ch.Kind == domain.ChangeAmendLink && (!exists || v.retired != nil)) {
					rows.Close()
					return fmt.Errorf("invalid relationship history at %d", seq)
				}
				if !exists {
					v.created = seq
				}
				v.link = domain.Link{ID: id, FromNodeID: historyString(ch.Payload, "from_node_id"), ToNodeID: historyString(ch.Payload, "to_node_id"), Type: historyString(ch.Payload, "type"), NamespaceID: ch.NamespaceID, Meta: historyMap(ch.Payload, "meta")}
				links[id] = v
			case domain.ChangeRetireLink:
				id := historyString(ch.Payload, "link_id")
				v, exists := links[id]
				if !exists || v.retired != nil {
					rows.Close()
					return fmt.Errorf("invalid relationship retirement at %d", seq)
				}
				s := seq
				v.retired = &s
				links[id] = v
			case domain.ChangeRestoreLink:
				id := historyString(ch.Payload, "link_id")
				v, exists := links[id]
				if !exists || v.retired == nil {
					rows.Close()
					return fmt.Errorf("invalid relationship restoration at %d", seq)
				}
				v.retired = nil
				links[id] = v
			case domain.ChangeCreateMaterial, domain.ChangeAmendMaterial:
				id := historyString(ch.Payload, "material_id")
				v, exists := materials[id]
				if id == "" || (ch.Kind == domain.ChangeCreateMaterial && exists) || (ch.Kind == domain.ChangeAmendMaterial && (!exists || v.retired != nil)) {
					rows.Close()
					return fmt.Errorf("invalid material history at %d", seq)
				}
				m, e := materialFromHistory(ch)
				if e != nil {
					rows.Close()
					return e
				}
				if !exists {
					v.created = seq
				}
				v.material = *m
				materials[id] = v
			case domain.ChangeRetireMaterial:
				id := historyString(ch.Payload, "material_id")
				v, exists := materials[id]
				if !exists || v.retired != nil {
					rows.Close()
					return fmt.Errorf("invalid material retirement at %d", seq)
				}
				x := seq
				v.retired = &x
				materials[id] = v
			case domain.ChangeRestoreMaterial:
				id := historyString(ch.Payload, "material_id")
				v, exists := materials[id]
				if !exists || v.retired == nil {
					rows.Close()
					return fmt.Errorf("invalid material restoration at %d", seq)
				}
				v.retired = nil
				materials[id] = v
			case domain.ChangeCreateRoleAssignment:
				id := historyString(ch.Payload, "role_assignment_id")
				if _, exists := roles[id]; id == "" || exists {
					rows.Close()
					return fmt.Errorf("invalid role history at %d", seq)
				}
				roles[id] = roleState{role: domain.RoleAssignment{ID: id, NodeID: historyString(ch.Payload, "node_id"), NamespaceID: historyString(ch.Payload, "namespace_id"), Role: historyString(ch.Payload, "role"), Meta: historyMap(ch.Payload, "meta")}, created: seq}
			case domain.ChangeRetireRoleAssignment:
				id := historyString(ch.Payload, "role_assignment_id")
				v, exists := roles[id]
				if !exists || v.retired != nil {
					rows.Close()
					return fmt.Errorf("invalid role retirement at %d", seq)
				}
				x := seq
				v.retired = &x
				roles[id] = v

			}
		}
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	linkIDs := make([]string, 0, len(links))
	for id := range links {
		linkIDs = append(linkIDs, id)
	}
	nodeIDs := make([]string, 0, len(nodes))
	for id := range nodes {
		nodeIDs = append(nodeIDs, id)
	}
	materialIDs := make([]string, 0, len(materials))
	for id := range materials {
		materialIDs = append(materialIDs, id)
	}
	roleIDs := make([]string, 0, len(roles))
	for id := range roles {
		roleIDs = append(roleIDs, id)
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM materials WHERE NOT (material_id = ANY($1))`, pq.Array(materialIDs)); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM role_assignments WHERE NOT (role_assignment_id = ANY($1))`, pq.Array(roleIDs)); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM links WHERE NOT (link_id = ANY($1))`, pq.Array(linkIDs)); err != nil {
		return err
	}
	for _, v := range nodes {
		b, e := json.Marshal(v.node.Meta)
		if e != nil {
			return e
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO nodes(node_id,title,meta_json,created_seq,retired_seq) VALUES($1,$2,$3,$4,$5) ON CONFLICT(node_id) DO UPDATE SET title=EXCLUDED.title,meta_json=EXCLUDED.meta_json,created_seq=EXCLUDED.created_seq,retired_seq=EXCLUDED.retired_seq`, v.node.ID, v.node.Title, b, v.created, v.retired)
		if err != nil {
			return err
		}
	}
	for _, v := range links {
		b, e := json.Marshal(v.link.Meta)
		if e != nil {
			return e
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO links(link_id,from_node_id,to_node_id,type,namespace_id,meta_json,created_seq,retired_seq) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(link_id) DO UPDATE SET from_node_id=EXCLUDED.from_node_id,to_node_id=EXCLUDED.to_node_id,type=EXCLUDED.type,namespace_id=EXCLUDED.namespace_id,meta_json=EXCLUDED.meta_json,created_seq=EXCLUDED.created_seq,retired_seq=EXCLUDED.retired_seq`, v.link.ID, v.link.FromNodeID, v.link.ToNodeID, v.link.Type, v.link.NamespaceID, b, v.created, v.retired)
		if err != nil {
			return err
		}
	}
	for _, v := range materials {
		b, e := json.Marshal(v.material.Meta)
		if e != nil {
			return e
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO materials(material_id,node_id,content_ref,media_type,byte_size,hash,meta_json,created_seq,retired_seq) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(material_id) DO UPDATE SET node_id=EXCLUDED.node_id,content_ref=EXCLUDED.content_ref,media_type=EXCLUDED.media_type,byte_size=EXCLUDED.byte_size,hash=EXCLUDED.hash,meta_json=EXCLUDED.meta_json,created_seq=EXCLUDED.created_seq,retired_seq=EXCLUDED.retired_seq`, v.material.ID, v.material.NodeID, v.material.ContentRef, v.material.MediaType, v.material.ByteSize, v.material.Hash, b, v.created, v.retired)
		if err != nil {
			return err
		}
	}
	for _, v := range roles {
		b, e := json.Marshal(v.role.Meta)
		if e != nil {
			return e
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO role_assignments(role_assignment_id,node_id,namespace_id,role,meta_json,created_seq,retired_seq) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(role_assignment_id) DO UPDATE SET node_id=EXCLUDED.node_id,namespace_id=EXCLUDED.namespace_id,role=EXCLUDED.role,meta_json=EXCLUDED.meta_json,created_seq=EXCLUDED.created_seq,retired_seq=EXCLUDED.retired_seq`, v.role.ID, v.role.NodeID, v.role.NamespaceID, v.role.Role, b, v.created, v.retired)
		if err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM nodes WHERE NOT (node_id = ANY($1))`, pq.Array(nodeIDs)); err != nil {
		return err
	}
	return nil
}

// VerifyGraphProjections compares current node, relationship, material and role state to a replay inside a
// savepoint, then always rolls the replay back. Caller holds the writer lock.
func (t *PostgresTx) VerifyGraphProjections(ctx context.Context) error {
	before, err := graphDigest(ctx, t.tx)
	if err != nil {
		return err
	}
	if _, err = t.tx.ExecContext(ctx, `SAVEPOINT verify_graph`); err != nil {
		return err
	}
	if err = rebuildGraphProjections(ctx, t.tx); err != nil {
		return fmt.Errorf("graph replay failed: %w", err)
	}
	after, err := graphDigest(ctx, t.tx)
	if err != nil {
		return err
	}
	if _, err = t.tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT verify_graph`); err != nil {
		return err
	}
	if _, err = t.tx.ExecContext(ctx, `RELEASE SAVEPOINT verify_graph`); err != nil {
		return err
	}
	if before != after {
		return fmt.Errorf("graph projections disagree with authoritative history")
	}
	return nil
}
func graphDigest(ctx context.Context, tx *sql.Tx) (string, error) {
	var digest string
	err := tx.QueryRowContext(ctx, `SELECT jsonb_build_array(
 COALESCE((SELECT jsonb_agg(jsonb_build_array(node_id,title,meta_json,created_seq,retired_seq) ORDER BY node_id) FROM nodes),'[]'::jsonb),
 COALESCE((SELECT jsonb_agg(jsonb_build_array(link_id,from_node_id,to_node_id,type,namespace_id,meta_json,created_seq,retired_seq) ORDER BY link_id) FROM links),'[]'::jsonb),
 COALESCE((SELECT jsonb_agg(jsonb_build_array(material_id,node_id,content_ref,media_type,byte_size,hash,meta_json,created_seq,retired_seq) ORDER BY material_id) FROM materials),'[]'::jsonb),
 COALESCE((SELECT jsonb_agg(jsonb_build_array(role_assignment_id,node_id,namespace_id,role,meta_json,created_seq,retired_seq) ORDER BY role_assignment_id) FROM role_assignments),'[]'::jsonb))::text`).Scan(&digest)
	return digest, err
}

// VerifyProjections serializes with Kernel writers while checking projections.
func (s *PostgresStore) VerifyProjections(ctx context.Context) error {
	if tx, ok := transactionFor(ctx, s.db); ok {
		return (&PostgresTx{tx: tx, db: s.db}).VerifyGraphProjections(ctx)
	}
	if _, exists := ctx.Value(transactionKey{}).(boundTransaction); exists {
		return fmt.Errorf("cross-ledger projection verification is not supported")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(834197260)`); err != nil {
		return err
	}
	if err = (&PostgresTx{tx: tx, db: s.db}).VerifyGraphProjections(ctx); err != nil {
		return err
	}
	return tx.Commit()
}
