package main

import (
	"os"
	"testing"
)

func TestValidDSNRejectsOtherAuthorities(t *testing.T) {
	valid := "postgres://garden_foundation_writer:test@127.0.0.1:5432/garden_local_synthetic?sslmode=disable&search_path=garden_product"
	if !validDSN(valid, "garden_product") {
		t.Fatal("valid synthetic DSN denied")
	}
	for _, s := range []string{"postgres://garden_foundation_writer:test@localhost:5432/garden_local_synthetic?sslmode=disable&search_path=garden_product", "postgres://garden_foundation_writer:test@127.0.0.1:5432/production?sslmode=disable&search_path=garden_product", "postgres://garden_foundation_writer:test@127.0.0.1:5432/garden_local_synthetic?sslmode=disable&search_path=garden_people"} {
		if validDSN(s, "garden_product") {
			t.Fatal("untrusted target accepted")
		}
	}
}

func TestLiveRecoveredProjections(t *testing.T) {
	base := os.Getenv("GARDEN_TEST_RECOVERY_DSN")
	if base == "" {
		t.Skip("disposable restored server not configured")
	}
	database := "garden_local_synthetic"
	if os.Getenv("GARDEN_TEST_RECOVERY_PROFILE") == "architecture-local" {
		database = "garden_architecture_local"
	}
	for _, schema := range []string{"garden_people", "garden_product", "garden_decision"} {
		if err := verifyForDatabase(base+"&search_path="+schema, schema, database); err != nil {
			t.Fatalf("%s: %v", schema, err)
		}
	}
	if root := os.Getenv("GARDEN_TEST_RECOVERY_MATERIAL_ROOT"); root != "" {
		if err := verifyMaterialsForDatabase(base+"&search_path=garden_product", root, database); err != nil {
			t.Fatalf("material recovery: %v", err)
		}
	}
}

func TestRecoveryProfilesDoNotCrossDatabases(t *testing.T) {
	synthetic := "postgres://garden_foundation_writer:test@127.0.0.1:5432/garden_local_synthetic?sslmode=disable&search_path=garden_product"
	actual := "postgres://garden_foundation_writer:test@127.0.0.1:5432/garden_architecture_local?sslmode=disable&search_path=garden_product"
	if !validDSNForDatabase(synthetic, "garden_product", "garden_local_synthetic") || !validDSNForDatabase(actual, "garden_product", "garden_architecture_local") || validDSNForDatabase(synthetic, "garden_product", "garden_architecture_local") || validDSNForDatabase(actual, "garden_product", "garden_local_synthetic") {
		t.Fatal("recovery database profile boundary failed")
	}
}
