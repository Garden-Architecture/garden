package domain

import (
	"fmt"
	"strings"
)

// CommandMetadata describes the user-level command that caused one or more
// immutable Operations. It is audit metadata, not a replacement for Changes.
type CommandMetadata struct {
	ID         string                 `json:"id,omitempty"`
	Type       string                 `json:"type,omitempty"`
	Attributes map[string]interface{} `json:"attributes,omitempty"`
}

// Validate permits omitted metadata for backward compatibility and requires a
// complete ID/type pair whenever command context is supplied.
func (c CommandMetadata) Validate() error {
	if c.ID == "" && c.Type == "" && len(c.Attributes) == 0 {
		return nil
	}
	if strings.TrimSpace(c.ID) == "" || strings.TrimSpace(c.Type) == "" {
		return fmt.Errorf("command id and type must be supplied together")
	}
	return nil
}
