package main

import (
	"os"
	"testing"
)

// These checks fail before connecting; no external database is contacted.
func TestRefusesNonSyntheticDatabaseTargets(t *testing.T) {
	previous := os.Args
	defer func() { os.Args = previous }()
	os.Args = []string{"garden-first", "provision"}
	for _, raw := range []string{
		"postgres://garden_first_admin:fixture@localhost/garden_first_fixture?sslmode=disable",
		"postgres://garden_first_admin:fixture@127.0.0.1/other?sslmode=disable",
		"postgres://other:fixture@127.0.0.1/garden_first_fixture?sslmode=disable",
		"postgres://garden_first_admin:fixture@127.0.0.1/garden_first_fixture?search_path=other",
	} {
		t.Setenv("GARDEN_FIRST_DSN", raw)
		if err := run(); err == nil {
			t.Fatal("non-synthetic database accepted")
		}
	}
}
