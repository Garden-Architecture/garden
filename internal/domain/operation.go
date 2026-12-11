// Modified from the Content Ledger source; see docs/provenance/content-ledger.md.

package domain

import "time"

// AuthorizationEvidence records the authority observed by the service at the
// effect boundary; it is not a replacement for its authoritative source.
type AuthorizationEvidence struct {
	Kind               string    `json:"kind"`
	CredentialID       string    `json:"credential_id,omitempty"`
	ConnectionID       string    `json:"connection_id,omitempty"`
	ConnectionPurpose  string    `json:"connection_purpose,omitempty"`
	ConnectionPosition int64     `json:"connection_position,omitempty"`
	Reference          string    `json:"reference"`
	PolicyVersion      string    `json:"policy_version,omitempty"`
	AuthorityLedger    string    `json:"authority_ledger,omitempty"`
	AuthorityPosition  int64     `json:"authority_position,omitempty"`
	CheckedAt          time.Time `json:"checked_at"`
}

// Operation represents an immutable record of an applied change
// Operations are append-only and form the canonical audit log
type Operation struct {
	ID            string                 `json:"id"`
	Seq           int64                  `json:"seq"`
	RecordedAt    time.Time              `json:"recorded_at"`
	OccurredAt    time.Time              `json:"occurred_at"`
	ActorID       string                 `json:"actor_id"`
	Capabilities  []string               `json:"capabilities"`
	PlanID        string                 `json:"plan_id"`
	PlanHash      string                 `json:"plan_hash"`
	Command       CommandMetadata        `json:"command,omitempty"`
	Class         int                    `json:"class"`
	ValidatorID   string                 `json:"validator_id,omitempty"`
	Changes       []Change               `json:"changes"`
	Authorization *AuthorizationEvidence `json:"authorization,omitempty"`
}

// Validate checks if the operation is valid
func (o Operation) Validate() error {
	if o.ID == "" {
		return ErrInvalidOperationID
	}
	if o.Seq <= 0 {
		return ErrInvalidSeq
	}
	if o.ActorID == "" {
		return ErrInvalidActorID
	}
	if o.PlanID == "" {
		return ErrInvalidPlanID
	}
	if o.PlanHash == "" {
		return ErrInvalidPlanHash
	}
	if err := o.Command.Validate(); err != nil {
		return err
	}
	return nil
}
