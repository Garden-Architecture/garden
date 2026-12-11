// Modified from the Content Ledger source; see docs/provenance/content-ledger.md.

package store

import (
	"context"
	"encoding/json"
	"garden.local/architecture/internal/domain"
)

// Descendants follows one relationship type outwards. Unlike graph expansion,
// it cannot walk back through a parent into unrelated sibling subtrees.
func (s *PostgresStore) Descendants(ctx context.Context, root, namespace, relationship string) ([]domain.Node, []domain.Link, error) {
	cte := `WITH RECURSIVE scope(node_id) AS (SELECT node_id FROM nodes WHERE node_id=$1 AND retired_seq IS NULL UNION SELECT l.to_node_id FROM links l JOIN scope s ON l.from_node_id=s.node_id WHERE l.type=$3 AND l.namespace_id=$2 AND l.retired_seq IS NULL) `
	q := Connection(ctx, s.db)
	rows, err := q.QueryContext(ctx, cte+`SELECT n.node_id,n.title,n.meta_json FROM nodes n JOIN scope s USING(node_id) WHERE n.retired_seq IS NULL ORDER BY n.node_id`, root, namespace, relationship)
	if err != nil {
		return nil, nil, err
	}
	nodes := []domain.Node{}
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
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, nil, err
	}
	rows, err = q.QueryContext(ctx, cte+`SELECT l.link_id,l.from_node_id,l.to_node_id,l.type,l.meta_json FROM links l JOIN scope s ON l.from_node_id=s.node_id WHERE l.type=$3 AND l.namespace_id=$2 AND l.retired_seq IS NULL ORDER BY l.link_id`, root, namespace, relationship)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	links := []domain.Link{}
	for rows.Next() {
		var l domain.Link
		var meta []byte
		if err = rows.Scan(&l.ID, &l.FromNodeID, &l.ToNodeID, &l.Type, &meta); err != nil {
			return nil, nil, err
		}
		l.NamespaceID = &namespace
		if err = json.Unmarshal(meta, &l.Meta); err != nil {
			return nil, nil, err
		}
		links = append(links, l)
	}
	return nodes, links, rows.Err()
}
