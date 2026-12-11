package main

import (
	"net/url"
	"strings"
	"testing"
)

func TestValidateRecoveryAdmitsOnlyIndependentSyntheticDestination(t *testing.T) {
	sourceID := strings.Repeat("a", 64)
	recoveryID := strings.Repeat("b", 64)
	fixture := strings.Repeat("c", 32)
	schema := "ga_demo_" + strings.Repeat("d", 24) + "2"
	base := func() (syntheticRecoveryEnv, *url.URL, *url.URL) {
		env := syntheticRecoveryEnv{sourceID: sourceID, recoveryID: recoveryID, fixture: fixture}
		source := &url.URL{Scheme: "postgres", User: url.UserPassword("garden_test", "synthetic-test-only"), Host: "127.0.0.1:54321", Path: "/garden_test", RawQuery: "sslmode=disable&search_path=" + schema}
		recovery := &url.URL{Scheme: "postgres", User: url.UserPassword("garden_test", "synthetic-test-only"), Host: "127.0.0.1:54322", Path: "/garden_test", RawQuery: "sslmode=disable"}
		return env, source, recovery
	}
	env, source, recovery := base()
	admitted, err := validateRecovery(env, source, recovery, schema)
	if err != nil {
		t.Fatalf("valid synthetic recovery rejected: %v", err)
	}
	parsed, err := url.Parse(admitted)
	if err != nil || parsed.Query().Get("search_path") != schema || parsed.Query().Get("sslmode") != "disable" || parsed.Host != "127.0.0.1:54322" {
		t.Fatalf("admitted recovery DSN not bound to source schema: %s", admitted)
	}
	cases := []struct {
		name   string
		mutate func(*syntheticRecoveryEnv, *url.URL, *url.URL)
		schema string
	}{
		{name: "same container", mutate: func(e *syntheticRecoveryEnv, _, _ *url.URL) { e.recoveryID = e.sourceID }},
		{name: "missing fixture", mutate: func(e *syntheticRecoveryEnv, _, _ *url.URL) { e.fixture = "" }},
		{name: "non-hex fixture", mutate: func(e *syntheticRecoveryEnv, _, _ *url.URL) { e.fixture = strings.Repeat("z", 32) }},
		{name: "remote source", mutate: func(_ *syntheticRecoveryEnv, s, _ *url.URL) { s.Host = "10.0.0.8:54321" }},
		{name: "remote destination", mutate: func(_ *syntheticRecoveryEnv, _, r *url.URL) { r.Host = "10.0.0.8:54322" }},
		{name: "shared database", mutate: func(_ *syntheticRecoveryEnv, s, r *url.URL) { r.Host = s.Host }},
		{name: "non-test database", mutate: func(_ *syntheticRecoveryEnv, _, r *url.URL) { r.Path = "/garden_production" }},
		{name: "other database user", mutate: func(_ *syntheticRecoveryEnv, _, r *url.URL) { r.User = url.User("other") }},
		{name: "other destination schema", mutate: func(_ *syntheticRecoveryEnv, _, r *url.URL) {
			r.RawQuery = "search_path=ga_demo_" + strings.Repeat("d", 24) + "3"
		}},
		{name: "wider schema", mutate: func(_ *syntheticRecoveryEnv, _, _ *url.URL) {}, schema: "public"},
	}
	for _, c := range cases {
		env, source, recovery := base()
		checkSchema := schema
		if c.schema != "" {
			checkSchema = c.schema
		}
		c.mutate(&env, source, recovery)
		if _, err := validateRecovery(env, source, recovery, checkSchema); err == nil {
			t.Fatalf("%s admitted", c.name)
		}
	}
}
