// Modified from the Content Ledger source; see docs/provenance/content-ledger.md.

package domain

// Intent represents a proposed change to the system
// Intents are expanded into atomic Changes by the planner
type Intent struct {
	Kind        string                 `json:"kind"`
	NamespaceID *string                `json:"namespace_id,omitempty"`
	Payload     map[string]interface{} `json:"payload"`
}

// Intent kinds
const (
	IntentActivateValidator = "ActivateValidator"
	IntentAmendMaterial     = "AmendMaterial"
	IntentRestoreMaterial   = "RestoreMaterial"
	IntentAmendNode         = "AmendNode"
	IntentAmendLink         = "AmendLink"
	IntentRestoreLink       = "RestoreLink"
	IntentCreateNode        = "CreateNode"
	IntentCreateLink        = "CreateLink"
	IntentCreateMaterial    = "CreateMaterial"
	IntentAssignRole        = "AssignRole"
	IntentRetireNode        = "RetireNode"
	IntentRetireLink        = "RetireLink"
	IntentRetireMaterial    = "RetireMaterial"
	IntentMove              = "Move"
)

// Validate checks if the intent is valid
func (i Intent) Validate() error {
	if i.Kind == "" {
		return ErrInvalidIntentKind
	}
	validKinds := map[string]bool{
		IntentActivateValidator: true,
		IntentAmendMaterial:     true,
		IntentRestoreMaterial:   true,
		IntentAmendNode:         true,
		IntentAmendLink:         true,
		IntentRestoreLink:       true,
		IntentCreateNode:        true,
		IntentCreateLink:        true,
		IntentCreateMaterial:    true,
		IntentAssignRole:        true,
		IntentRetireNode:        true,
		IntentRetireLink:        true,
		IntentRetireMaterial:    true,
		IntentMove:              true,
	}
	if !validKinds[i.Kind] {
		return ErrInvalidIntentKind
	}
	return nil
}
