// Modified from the Content Ledger source; see docs/provenance/content-ledger.md.

package planner

import (
	"testing"

	"garden.local/architecture/internal/domain"
)

func TestHashPlanIncludesCanonicalCommandMetadata(t *testing.T) {
	hasher := NewHasher()
	namespaceID := "ContentLedger:/Hash"
	intents := []domain.Intent{{
		Kind: domain.IntentCreateNode,
		Payload: map[string]interface{}{
			"node_id": "node:test",
			"title":   "Test",
		},
	}}
	changes := []domain.Change{{
		Kind: domain.ChangeCreateNode,
		Payload: map[string]interface{}{
			"node_id": "node:test",
			"title":   "Test",
		},
	}}
	first := domain.CommandMetadata{
		ID:   "cmd:test",
		Type: "import_document",
		Attributes: map[string]interface{}{
			"source_filename": "test.md",
			"section_count":   2,
		},
	}
	sameDifferentMapOrder := domain.CommandMetadata{
		ID:   "cmd:test",
		Type: "import_document",
		Attributes: map[string]interface{}{
			"section_count":   2,
			"source_filename": "test.md",
		},
	}
	changed := domain.CommandMetadata{
		ID:   "cmd:test",
		Type: "import_document",
		Attributes: map[string]interface{}{
			"source_filename": "other.md",
			"section_count":   2,
		},
	}

	hash, err := hasher.HashPlan(&namespaceID, intents, changes, first, "policy:test")
	if err != nil {
		t.Fatalf("HashPlan() error = %v", err)
	}
	sameHash, err := hasher.HashPlan(&namespaceID, intents, changes, sameDifferentMapOrder, "policy:test")
	if err != nil {
		t.Fatalf("HashPlan() reordered metadata error = %v", err)
	}
	if hash != sameHash {
		t.Fatalf("canonical metadata hashes differ: %q != %q", hash, sameHash)
	}
	changedHash, err := hasher.HashPlan(&namespaceID, intents, changes, changed, "policy:test")
	if err != nil {
		t.Fatalf("HashPlan() changed metadata error = %v", err)
	}
	if hash == changedHash {
		t.Fatalf("hash did not change with command metadata")
	}
	if _, err := hasher.HashPlan(&namespaceID, intents, changes, domain.CommandMetadata{}, "policy:test"); err != nil {
		t.Fatalf("empty command metadata is not backward compatible: %v", err)
	}
}
