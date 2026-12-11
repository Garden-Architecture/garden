// Modified from the Content Ledger source; see docs/provenance/content-ledger.md.

package planner

import (
	"context"
	"fmt"
	"math"

	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/store"
	"github.com/google/uuid"
)

// Expander expands intents into atomic changes
type Expander struct{}

// NewExpander creates a new expander
func NewExpander() *Expander {
	return &Expander{}
}

// Expand expands intents into atomic changes
func (e *Expander) Expand(ctx context.Context, intents []domain.Intent, namespaceID *string, asofSeq int64, store store.Store) ([]domain.Change, error) {
	var changes []domain.Change

	for _, intent := range intents {
		expanded, err := e.expandIntent(ctx, intent, namespaceID, asofSeq, store)
		if err != nil {
			return nil, fmt.Errorf("failed to expand intent %s: %w", intent.Kind, err)
		}
		changes = append(changes, expanded...)
	}

	return changes, nil
}

// expandIntent expands a single intent into one or more changes
func (e *Expander) expandIntent(ctx context.Context, intent domain.Intent, namespaceID *string, asofSeq int64, store store.Store) ([]domain.Change, error) {
	switch intent.Kind {
	case domain.IntentActivateValidator:
		from, fromOK := intent.Payload["from"].(string)
		to, toOK := intent.Payload["to"].(string)
		if !fromOK || !toOK || from == "" || to == "" || from == to || len(intent.Payload) != 2 || namespaceID != nil {
			return nil, fmt.Errorf("invalid validator transition")
		}
		return []domain.Change{{Kind: domain.ChangeActivateValidator, Payload: map[string]interface{}{"from": from, "to": to}}}, nil
	case domain.IntentAmendNode:
		id, _ := intent.Payload["node_id"].(string)
		title, _ := intent.Payload["title"].(string)
		if id == "" || title == "" {
			return nil, fmt.Errorf("node_id and title required")
		}
		meta, _ := intent.Payload["meta"].(map[string]interface{})
		if meta == nil {
			meta = map[string]interface{}{}
		}
		return []domain.Change{{Kind: domain.ChangeAmendNode, NamespaceID: namespaceID, Payload: map[string]interface{}{"node_id": id, "title": title, "meta": meta}}}, nil
	case domain.IntentAmendLink, domain.IntentMove:
		id, _ := intent.Payload["link_id"].(string)
		if id == "" {
			return nil, fmt.Errorf("link_id required")
		}
		changes, err := e.expandCreateLink(intent, namespaceID, asofSeq, store)
		if err != nil {
			return nil, err
		}
		changes[0].Kind = domain.ChangeAmendLink
		return changes, nil
	case domain.IntentRestoreLink:
		id, _ := intent.Payload["link_id"].(string)
		if id == "" {
			return nil, fmt.Errorf("link_id required")
		}
		return []domain.Change{{Kind: domain.ChangeRestoreLink, NamespaceID: namespaceID, Payload: map[string]interface{}{"link_id": id}}}, nil
	case domain.IntentCreateNode:
		return e.expandCreateNode(intent, namespaceID)
	case domain.IntentCreateLink:
		return e.expandCreateLink(intent, namespaceID, asofSeq, store)
	case domain.IntentAmendMaterial:
		id, _ := intent.Payload["material_id"].(string)
		if id == "" {
			return nil, fmt.Errorf("material_id required")
		}
		changes, err := e.expandCreateMaterial(intent, namespaceID, asofSeq, store)
		if err != nil {
			return nil, err
		}
		changes[0].Kind = domain.ChangeAmendMaterial
		return changes, nil
	case domain.IntentRestoreMaterial:
		id, _ := intent.Payload["material_id"].(string)
		if id == "" {
			return nil, fmt.Errorf("material_id required")
		}
		return []domain.Change{{Kind: domain.ChangeRestoreMaterial, Payload: map[string]interface{}{"material_id": id}}}, nil
	case domain.IntentCreateMaterial:
		return e.expandCreateMaterial(intent, namespaceID, asofSeq, store)
	case domain.IntentAssignRole:
		return e.expandAssignRole(intent, namespaceID)
	case domain.IntentRetireNode:
		return e.expandRetireNode(intent)
	case domain.IntentRetireLink:
		return e.expandRetireLink(intent)
	case domain.IntentRetireMaterial:
		return e.expandRetireMaterial(intent)
	default:
		return nil, fmt.Errorf("unknown intent kind: %s", intent.Kind)
	}
}

func (e *Expander) expandCreateNode(intent domain.Intent, namespaceID *string) ([]domain.Change, error) {
	// Extract node ID from payload or generate one
	nodeID, ok := intent.Payload["node_id"].(string)
	if !ok || nodeID == "" {
		nodeID = "node:" + uuid.New().String()
	}

	title, ok := intent.Payload["title"].(string)
	if !ok || title == "" {
		return nil, fmt.Errorf("title is required for CreateNode")
	}

	meta, _ := intent.Payload["meta"].(map[string]interface{})
	if meta == nil {
		meta = make(map[string]interface{})
	}

	change := domain.Change{
		Kind:        domain.ChangeCreateNode,
		NamespaceID: namespaceID,
		Payload: map[string]interface{}{
			"node_id": nodeID,
			"title":   title,
			"meta":    meta,
		},
	}

	return []domain.Change{change}, nil
}

func (e *Expander) expandCreateLink(intent domain.Intent, namespaceID *string, asofSeq int64, store store.Store) ([]domain.Change, error) {
	// Extract link fields
	fromNodeID, ok := intent.Payload["from_node_id"].(string)
	if !ok || fromNodeID == "" {
		return nil, fmt.Errorf("from_node_id is required for CreateLink")
	}

	toNodeID, ok := intent.Payload["to_node_id"].(string)
	if !ok || toNodeID == "" {
		return nil, fmt.Errorf("to_node_id is required for CreateLink")
	}

	linkType, ok := intent.Payload["type"].(string)
	if !ok || linkType == "" {
		return nil, fmt.Errorf("type is required for CreateLink")
	}

	// Use namespace from intent if provided, otherwise use default
	nsID := namespaceID
	if intent.NamespaceID != nil {
		nsID = intent.NamespaceID
	}

	// Check if nodes exist (simplified - in real implementation, we'd check via store)
	// For now, we'll assume nodes exist or will be created

	linkID, ok := intent.Payload["link_id"].(string)
	if !ok || linkID == "" {
		linkID = "link:" + uuid.New().String()
	}

	meta, _ := intent.Payload["meta"].(map[string]interface{})
	if meta == nil {
		meta = make(map[string]interface{})
	}

	change := domain.Change{
		Kind:        domain.ChangeCreateLink,
		NamespaceID: nsID,
		Payload: map[string]interface{}{
			"link_id":      linkID,
			"from_node_id": fromNodeID,
			"to_node_id":   toNodeID,
			"type":         linkType,
			"meta":         meta,
		},
	}

	return []domain.Change{change}, nil
}

func (e *Expander) expandCreateMaterial(intent domain.Intent, namespaceID *string, asofSeq int64, store store.Store) ([]domain.Change, error) {
	nodeID, ok := intent.Payload["node_id"].(string)
	if !ok || nodeID == "" {
		return nil, fmt.Errorf("node_id is required for CreateMaterial")
	}

	contentRef, ok := intent.Payload["content_ref"].(string)
	if !ok || contentRef == "" {
		return nil, fmt.Errorf("content_ref is required for CreateMaterial")
	}

	var mediaType *string
	if value, exists := intent.Payload["media_type"]; exists && value != nil {
		typeName, ok := value.(string)
		if !ok || typeName == "" {
			return nil, fmt.Errorf("invalid media_type")
		}
		mediaType = &typeName
	}
	var byteSize *int64
	if value, exists := intent.Payload["byte_size"]; exists && value != nil {
		number, ok := value.(float64)
		if !ok || number < 0 || number > 9007199254740991 || math.Trunc(number) != number {
			return nil, fmt.Errorf("invalid byte_size")
		}
		size := int64(number)
		byteSize = &size
	}

	materialID, ok := intent.Payload["material_id"].(string)
	if !ok || materialID == "" {
		materialID = "material:" + uuid.New().String()
	}

	hash, _ := intent.Payload["hash"].(string)
	meta, _ := intent.Payload["meta"].(map[string]interface{})
	if meta == nil {
		meta = make(map[string]interface{})
	}

	payload := map[string]interface{}{
		"material_id": materialID,
		"node_id":     nodeID,
		"content_ref": contentRef,
		"media_type":  mediaType,
		"byte_size":   byteSize,
		"meta":        meta,
	}
	if hash != "" {
		payload["hash"] = hash
	}

	change := domain.Change{
		Kind:        domain.ChangeCreateMaterial,
		NamespaceID: namespaceID,
		Payload:     payload,
	}

	return []domain.Change{change}, nil
}

func (e *Expander) expandAssignRole(intent domain.Intent, namespaceID *string) ([]domain.Change, error) {
	nodeID, ok := intent.Payload["node_id"].(string)
	if !ok || nodeID == "" {
		return nil, fmt.Errorf("node_id is required for AssignRole")
	}

	role, ok := intent.Payload["role"].(string)
	if !ok || role == "" {
		return nil, fmt.Errorf("role is required for AssignRole")
	}

	nsID := namespaceID
	if intent.NamespaceID != nil {
		nsID = intent.NamespaceID
	}
	if nsID == nil {
		return nil, fmt.Errorf("namespace_id is required for AssignRole")
	}

	roleAssignmentID, ok := intent.Payload["role_assignment_id"].(string)
	if !ok || roleAssignmentID == "" {
		roleAssignmentID = "role:" + uuid.New().String()
	}

	meta, _ := intent.Payload["meta"].(map[string]interface{})
	if meta == nil {
		meta = make(map[string]interface{})
	}

	change := domain.Change{
		Kind:        domain.ChangeCreateRoleAssignment,
		NamespaceID: nsID,
		Payload: map[string]interface{}{
			"role_assignment_id": roleAssignmentID,
			"node_id":            nodeID,
			"namespace_id":       *nsID,
			"role":               role,
			"meta":               meta,
		},
	}

	return []domain.Change{change}, nil
}

func (e *Expander) expandRetireNode(intent domain.Intent) ([]domain.Change, error) {
	nodeID, ok := intent.Payload["node_id"].(string)
	if !ok || nodeID == "" {
		return nil, fmt.Errorf("node_id is required for RetireNode")
	}

	change := domain.Change{
		Kind:    domain.ChangeRetireNode,
		Payload: map[string]interface{}{"node_id": nodeID},
	}

	return []domain.Change{change}, nil
}

func (e *Expander) expandRetireLink(intent domain.Intent) ([]domain.Change, error) {
	linkID, ok := intent.Payload["link_id"].(string)
	if !ok || linkID == "" {
		return nil, fmt.Errorf("link_id is required for RetireLink")
	}

	change := domain.Change{
		Kind:    domain.ChangeRetireLink,
		Payload: map[string]interface{}{"link_id": linkID},
	}

	return []domain.Change{change}, nil
}

func (e *Expander) expandRetireMaterial(intent domain.Intent) ([]domain.Change, error) {
	materialID, ok := intent.Payload["material_id"].(string)
	if !ok || materialID == "" {
		return nil, fmt.Errorf("material_id is required for RetireMaterial")
	}

	change := domain.Change{
		Kind:    domain.ChangeRetireMaterial,
		Payload: map[string]interface{}{"material_id": materialID},
	}

	return []domain.Change{change}, nil
}

func (e *Expander) expandMove(intent domain.Intent, namespaceID *string, asofSeq int64, store store.Store) ([]domain.Change, error) {
	// Move is: RetireLink (old parent) + CreateLink (new parent)
	linkID, ok := intent.Payload["link_id"].(string)
	if !ok || linkID == "" {
		return nil, fmt.Errorf("link_id is required for Move")
	}

	toNodeID, ok := intent.Payload["to_node_id"].(string)
	if !ok || toNodeID == "" {
		return nil, fmt.Errorf("to_node_id is required for Move")
	}

	// Get the existing link to find from_node_id and type
	// For now, we'll require these in the payload
	fromNodeID, ok := intent.Payload["from_node_id"].(string)
	if !ok || fromNodeID == "" {
		return nil, fmt.Errorf("from_node_id is required for Move")
	}

	linkType, ok := intent.Payload["type"].(string)
	if !ok || linkType == "" {
		return nil, fmt.Errorf("type is required for Move")
	}

	nsID := namespaceID
	if intent.NamespaceID != nil {
		nsID = intent.NamespaceID
	}

	// Retire old link
	retireChange := domain.Change{
		Kind:    domain.ChangeRetireLink,
		Payload: map[string]interface{}{"link_id": linkID},
	}

	// Create new link (with same ID or new ID?)
	// For Move, we typically keep the same link ID but update the to_node_id
	// However, since we're retiring and creating, we might need a new link ID
	newLinkID := "link:" + uuid.New().String()
	meta, _ := intent.Payload["meta"].(map[string]interface{})
	if meta == nil {
		meta = make(map[string]interface{})
	}

	createChange := domain.Change{
		Kind:        domain.ChangeCreateLink,
		NamespaceID: nsID,
		Payload: map[string]interface{}{
			"link_id":      newLinkID,
			"from_node_id": fromNodeID,
			"to_node_id":   toNodeID,
			"type":         linkType,
			"meta":         meta,
		},
	}

	return []domain.Change{retireChange, createChange}, nil
}
