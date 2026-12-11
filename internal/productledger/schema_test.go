package productledger

import (
	"encoding/json"
	"os"
	"testing"
)

func TestSharedMutationContractFixtures(t *testing.T) {
	content, err := os.ReadFile("../../contracts/product-mutation-v1-fixtures.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures []struct {
		Name, Kind string
		Data       map[string]interface{}
		Valid      bool
	}
	if err = json.Unmarshal(content, &fixtures); err != nil {
		t.Fatal(err)
	}
	for _, fixture := range fixtures {
		t.Run(fixture.Name, func(t *testing.T) {
			err := validateData(fixture.Kind, fixture.Data)
			if (err == nil) != fixture.Valid {
				t.Fatalf("valid=%v, error=%v", fixture.Valid, err)
			}
		})
	}
}

func TestOriginalValidatorDoesNotAcceptVersionNodes(t *testing.T) {
	for _, kind := range []string{"product-version", "product-tree-version"} {
		if err := validateData(kind, map[string]interface{}{"description": "example"}); err == nil {
			t.Fatalf("v1 accepted %s", kind)
		}
	}
}
