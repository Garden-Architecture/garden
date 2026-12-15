// Package contextgraph contains an experimental, in-memory derived graph.
// It is neither an authority nor a transport, and consumes complete Ledger
// operations in position order. Persistence and index rebuild are separate.
package contextgraph

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"

	"garden.local/architecture/internal/domain"
)

type Graph struct {
	position         int64
	nodes            map[string]domain.Node
	links            map[string]domain.Link
	materials        map[string]domain.Material
	retiredLinks     map[string]domain.Link
	retiredMaterials map[string]domain.Material
	applied          map[string][32]byte
	seenNodes        map[string]bool
	adjacency        map[string]map[string][]string
	recordIndex      map[string][]string
}
type Snapshot struct {
	Position      int64             `json:"position"`
	Root          string            `json:"root"`
	Nodes         []domain.Node     `json:"nodes"`
	Relationships []domain.Link     `json:"relationships"`
	Materials     []domain.Material `json:"materials"`
}

func New() *Graph {
	return &Graph{nodes: map[string]domain.Node{}, links: map[string]domain.Link{}, materials: map[string]domain.Material{}, retiredLinks: map[string]domain.Link{}, retiredMaterials: map[string]domain.Material{}, applied: map[string][32]byte{}, seenNodes: map[string]bool{}}
}
func cloneMap[K comparable, V any](a map[K]V) map[K]V {
	b := make(map[K]V, len(a))
	for k, v := range a {
		b[k] = v
	}
	return b
}
func decode(payload map[string]interface{}, dst interface{}) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}
func id(payload map[string]interface{}, key string) string { v, _ := payload[key].(string); return v }

// Apply validates and projects the complete operation on private copies. On
// failure neither position nor any partial graph update becomes visible.
func (g *Graph) Apply(op domain.Operation) error {
	if g == nil || op.ID == "" || op.Seq <= 0 {
		return fmt.Errorf("invalid operation")
	}
	raw, err := json.Marshal(op)
	if err != nil {
		return err
	}
	hash := sha256.Sum256(raw)
	if prior, ok := g.applied[op.ID]; ok {
		if prior == hash {
			return nil
		}
		return fmt.Errorf("conflicting operation identity")
	}
	if op.Seq != g.position+1 {
		return fmt.Errorf("missing or out-of-order operation")
	}
	nodes, links, materials := cloneMap(g.nodes), cloneMap(g.links), cloneMap(g.materials)
	oldLinks, oldMaterials := cloneMap(g.retiredLinks), cloneMap(g.retiredMaterials)
	seenNodes := cloneMap(g.seenNodes)
	for _, c := range op.Changes {
		switch c.Kind {
		case domain.ChangeCreateNode, domain.ChangeAmendNode:
			var n domain.Node
			if err = decode(c.Payload, &n); err != nil {
				return err
			}
			if err = n.Validate(); err != nil {
				return err
			}
			_, exists := nodes[n.ID]
			if c.Kind == domain.ChangeCreateNode && (exists || seenNodes[n.ID]) || c.Kind == domain.ChangeAmendNode && !exists {
				return fmt.Errorf("invalid node transition")
			}
			nodes[n.ID] = n
			seenNodes[n.ID] = true
		case domain.ChangeRetireNode:
			key := id(c.Payload, "node_id")
			if _, ok := nodes[key]; !ok {
				return fmt.Errorf("node unavailable")
			}
			delete(nodes, key)
		case domain.ChangeCreateLink, domain.ChangeAmendLink:
			var l domain.Link
			if err = decode(c.Payload, &l); err != nil {
				return err
			}
			l.NamespaceID = c.NamespaceID
			if err = l.Validate(); err != nil {
				return err
			}
			_, exists := links[l.ID]
			if c.Kind == domain.ChangeCreateLink && (exists || oldLinks[l.ID].ID != "") || c.Kind == domain.ChangeAmendLink && !exists {
				return fmt.Errorf("invalid relationship transition")
			}
			links[l.ID] = l
		case domain.ChangeRetireLink:
			key := id(c.Payload, "link_id")
			l, ok := links[key]
			if !ok {
				return fmt.Errorf("relationship unavailable")
			}
			oldLinks[key] = l
			delete(links, key)
		case domain.ChangeRestoreLink:
			key := id(c.Payload, "link_id")
			l, ok := oldLinks[key]
			if !ok {
				return fmt.Errorf("retired relationship unavailable")
			}
			links[key] = l
			delete(oldLinks, key)
		case domain.ChangeCreateMaterial, domain.ChangeAmendMaterial:
			var m domain.Material
			if err = decode(c.Payload, &m); err != nil {
				return err
			}
			if err = m.Validate(); err != nil {
				return err
			}
			_, exists := materials[m.ID]
			if c.Kind == domain.ChangeCreateMaterial && (exists || oldMaterials[m.ID].ID != "") || c.Kind == domain.ChangeAmendMaterial && !exists {
				return fmt.Errorf("invalid material transition")
			}
			materials[m.ID] = m
		case domain.ChangeRetireMaterial:
			key := id(c.Payload, "material_id")
			m, ok := materials[key]
			if !ok {
				return fmt.Errorf("material unavailable")
			}
			oldMaterials[key] = m
			delete(materials, key)
		case domain.ChangeRestoreMaterial:
			key := id(c.Payload, "material_id")
			m, ok := oldMaterials[key]
			if !ok {
				return fmt.Errorf("retired material unavailable")
			}
			materials[key] = m
			delete(oldMaterials, key)
		case domain.ChangeCreateRoleAssignment, domain.ChangeRetireRoleAssignment, domain.ChangeActivateValidator:
			// These do not alter this bounded graph but still advance its source position.
		default:
			return fmt.Errorf("unsupported change kind %q", c.Kind)
		}
	}
	for _, l := range links {
		if _, ok := nodes[l.FromNodeID]; !ok {
			return fmt.Errorf("missing relationship source")
		}
		if _, ok := nodes[l.ToNodeID]; !ok {
			return fmt.Errorf("missing relationship target")
		}
	}
	for _, m := range materials {
		if _, ok := nodes[m.NodeID]; !ok {
			return fmt.Errorf("missing material node")
		}
	}
	g.nodes, g.links, g.materials, g.retiredLinks, g.retiredMaterials = nodes, links, materials, oldLinks, oldMaterials
	g.seenNodes = seenNodes
	g.adjacency = nil
	g.recordIndex = nil
	g.position = op.Seq
	g.applied[op.ID] = hash
	return nil
}

// QualifiedEndpoint names an independently authoritative Node. It is an
// identifier only: the index does not establish target existence or consent.
type QualifiedEndpoint struct {
	Tenant string `json:"tenant"`
	Ledger string `json:"ledger"`
	ID     string `json:"id"`
}

func recordKey(kind, direction string, endpoint *QualifiedEndpoint) string {
	b, _ := json.Marshal([]interface{}{kind, direction, endpoint})
	return string(b)
}

// Records is a bounded current-position selection from authoritative history.
// Indexes are derived and are discarded whenever a complete operation applies.
// Callers must authorize the exact requested kind, direction and endpoint.
func (g *Graph) Records(kind, direction string, endpoint *QualifiedEndpoint, after string, limit int) ([]domain.Node, string, error) {
	if kind == "" || len(kind) > 128 || limit < 1 || limit > 500 || len(after) > 512 {
		return nil, "", fmt.Errorf("invalid record selection")
	}
	if endpoint == nil && direction != "" || endpoint != nil && (direction != "from" && direction != "to" || endpoint.Tenant == "" || endpoint.Ledger == "" || endpoint.ID == "") {
		return nil, "", fmt.Errorf("invalid endpoint selection")
	}
	if g.recordIndex == nil {
		g.recordIndex = make(map[string][]string)
		for id, n := range g.nodes {
			k, _ := n.Meta["resource_type"].(string)
			if k == "" {
				continue
			}
			key := recordKey(k, "", nil)
			g.recordIndex[key] = append(g.recordIndex[key], id)
			data, _ := n.Meta["data"].(map[string]interface{})
			for _, d := range []string{"from", "to"} {
				r, _ := data[d].(map[string]interface{})
				tenant, _ := r["tenant"].(string)
				ledger, _ := r["ledger"].(string)
				target, _ := r["id"].(string)
				if len(r) == 3 && tenant != "" && ledger != "" && target != "" {
					e := &QualifiedEndpoint{Tenant: tenant, Ledger: ledger, ID: target}
					key = recordKey(k, d, e)
					g.recordIndex[key] = append(g.recordIndex[key], id)
				}
			}
		}
		for key := range g.recordIndex {
			sort.Strings(g.recordIndex[key])
		}
	}
	ids := g.recordIndex[recordKey(kind, direction, endpoint)]
	start := sort.SearchStrings(ids, after)
	for start < len(ids) && ids[start] <= after {
		start++
	}
	end := start + limit
	if end > len(ids) {
		end = len(ids)
	}
	out := make([]domain.Node, 0, end-start)
	for _, id := range ids[start:end] {
		out = append(out, g.nodes[id])
	}
	next := ""
	if end < len(ids) && end > start {
		next = ids[end-1]
	}
	var detached []domain.Node
	raw, err := json.Marshal(out)
	if err != nil {
		return nil, "", err
	}
	if err = json.Unmarshal(raw, &detached); err != nil {
		return nil, "", err
	}
	return detached, next, nil
}

// adjacencyFor is a bounded, rebuildable per-position derived index. Apply
// invalidates it; callers must serialize Graph access.
func (g *Graph) adjacencyFor(relationship string) map[string][]string {
	if g.adjacency == nil {
		g.adjacency = make(map[string]map[string][]string)
	}
	if index, ok := g.adjacency[relationship]; ok {
		return index
	}
	if len(g.adjacency) >= 32 {
		g.adjacency = make(map[string]map[string][]string)
	}
	index := make(map[string][]string)
	for _, link := range g.links {
		if link.Type == relationship {
			index[link.FromNodeID] = append(index[link.FromNodeID], link.ToNodeID)
		}
	}
	g.adjacency[relationship] = index
	return index
}

// Select follows a specified relationship type outwards from root; only the
// resulting Nodes, matching relationships and their Materials are disclosed.
// The caller is responsible for authorizing this exact scope before access.
func (g *Graph) Select(root, relationship string, maxNodes int) (Snapshot, error) {
	out := Snapshot{Position: g.position, Root: root, Nodes: []domain.Node{}, Relationships: []domain.Link{}, Materials: []domain.Material{}}
	if root == "" || relationship == "" || maxNodes < 1 || maxNodes > 10000 {
		return out, fmt.Errorf("invalid context")
	}
	if _, ok := g.nodes[root]; !ok {
		return out, fmt.Errorf("root unavailable")
	}
	seen := map[string]bool{root: true}
	queue := []string{root}
	adjacency := g.adjacencyFor(relationship)
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		for _, target := range adjacency[current] {
			if !seen[target] {
				if len(seen) >= maxNodes {
					return Snapshot{}, fmt.Errorf("context exceeds bound")
				}
				seen[target] = true
				queue = append(queue, target)
			}
		}
	}
	for k := range seen {
		out.Nodes = append(out.Nodes, g.nodes[k])
	}
	for _, l := range g.links {
		if l.Type == relationship && seen[l.FromNodeID] && seen[l.ToNodeID] {
			out.Relationships = append(out.Relationships, l)
		}
	}
	for _, m := range g.materials {
		if seen[m.NodeID] {
			out.Materials = append(out.Materials, m)
		}
	}
	sort.Slice(out.Nodes, func(i, j int) bool { return out.Nodes[i].ID < out.Nodes[j].ID })
	sort.Slice(out.Relationships, func(i, j int) bool { return out.Relationships[i].ID < out.Relationships[j].ID })
	sort.Slice(out.Materials, func(i, j int) bool { return out.Materials[i].ID < out.Materials[j].ID })
	var detached Snapshot
	raw, err := json.Marshal(out)
	if err != nil {
		return Snapshot{}, err
	}
	if err := json.Unmarshal(raw, &detached); err != nil {
		return Snapshot{}, err
	}
	return detached, nil
}

// Navigation is a bounded, shallow view. HasChildren means only that the
// derived source contains an outgoing relationship of this requested type;
// its disclosure requires authorization for that fact.
type NavigationItem struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	HasChildren bool   `json:"has_children"`
}
type Navigation struct {
	Position int64            `json:"position"`
	Root     NavigationItem   `json:"root"`
	Children []NavigationItem `json:"children"`
	Complete bool             `json:"complete"`
}

func (g *Graph) Navigate(root, relationship string, limit int) (Navigation, error) {
	out := Navigation{Position: g.position, Children: []NavigationItem{}}
	if root == "" || relationship == "" || limit < 1 || limit > 500 {
		return out, fmt.Errorf("invalid navigation request")
	}
	n, ok := g.nodes[root]
	if !ok {
		return out, fmt.Errorf("root unavailable")
	}
	adjacency := g.adjacencyFor(relationship)
	out.Root = NavigationItem{ID: n.ID, Title: n.Title, HasChildren: len(adjacency[root]) > 0}
	ids := append([]string(nil), adjacency[root]...)
	sort.Strings(ids)
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		if len(out.Children) >= limit {
			return out, nil
		}
		child, ok := g.nodes[id]
		if !ok {
			return Navigation{}, fmt.Errorf("child unavailable")
		}
		out.Children = append(out.Children, NavigationItem{ID: child.ID, Title: child.Title, HasChildren: len(adjacency[id]) > 0})
	}
	out.Complete = true
	return out, nil
}
