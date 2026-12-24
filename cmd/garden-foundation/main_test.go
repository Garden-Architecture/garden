package main

import "testing"

func TestFoundationRejectsNonSyntheticDatabase(t *testing.T) {
	valid := "postgres://garden_foundation_writer:fixture@127.0.0.1:5432/garden_local_synthetic?search_path=garden_people"
	if !safeDSN(valid, "garden_people") {
		t.Fatal("fixture rejected")
	}
	for _, raw := range []string{"postgres://garden_foundation_writer:fixture@localhost/garden_local_synthetic?search_path=garden_people", "postgres://garden_foundation_writer:fixture@127.0.0.1/real?search_path=garden_people", "postgres://other:fixture@127.0.0.1/garden_local_synthetic?search_path=garden_people", "postgres://garden_foundation_writer:fixture@127.0.0.1/garden_local_synthetic?search_path=public", "postgres://garden_foundation_writer:fixture@127.0.0.1/garden_local_synthetic?search_path=garden_people&dbname=real"} {
		if safeDSN(raw, "garden_people") {
			t.Fatal("non-synthetic target accepted")
		}
	}
}

func TestFoundationProfilesIsolateTargets(t *testing.T) {
	synthetic, tenant, err := foundationProfile("")
	if err != nil || synthetic != "garden_local_synthetic" || tenant != "garden.synthetic" {
		t.Fatal("synthetic default changed")
	}
	actual, tenant, err := foundationProfile("architecture-local")
	if err != nil || actual != "garden_architecture_local" || tenant != "garden.architecture" {
		t.Fatal("local architecture profile invalid")
	}
	source := "postgres://garden_foundation_writer:fixture@127.0.0.1:5432/garden_local_synthetic?search_path=garden_people"
	target := "postgres://garden_foundation_writer:fixture@127.0.0.1:5432/garden_architecture_local?search_path=garden_people"
	if !safeProfileDSN(source, "garden_people", synthetic) || !safeProfileDSN(target, "garden_people", actual) || safeProfileDSN(source, "garden_people", actual) || safeProfileDSN(target, "garden_people", synthetic) {
		t.Fatal("profiles must not accept each other's databases")
	}
	if _, _, err = foundationProfile("other"); err == nil {
		t.Fatal("unknown profile accepted")
	}
	named, tenant, err := foundationProfile("named:candidate")
	if err != nil || named != "garden_named_candidate" || tenant != "garden.named.candidate" {
		t.Fatal("named profile invalid")
	}
	candidate := "postgres://garden_foundation_writer:fixture@127.0.0.1:5432/garden_named_candidate?search_path=garden_people"
	if !safeProfileDSN(candidate, "garden_people", named) || safeProfileDSN(target, "garden_people", named) || safeProfileDSN(candidate, "garden_people", actual) {
		t.Fatal("named and existing profiles must not accept each other's databases")
	}
	org := "postgres://garden_foundation_writer:fixture@127.0.0.1:5432/garden_named_candidate?search_path=garden_organisation"
	if !safeProfileDSN(org, "garden_organisation", named) || safeProfileDSN(candidate, "garden_organisation", named) || safeProfileDSN(org, "garden_product", named) || safeProfileDSN(org, "garden_organisation", actual) {
		t.Fatal("Organisation foundation must target only its named schema")
	}
	if _, _, err = foundationProfile("named:../architecture"); err == nil {
		t.Fatal("unsafe named profile accepted")
	}
}
