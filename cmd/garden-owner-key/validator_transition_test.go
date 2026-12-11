package main

import "testing"

func TestSyntheticTransitionPinsSourceNotRecovery(t *testing.T) {
	if err := validateSyntheticTransitionFingerprint(syntheticSourceFingerprint); err != nil {
		t.Fatal(err)
	}
	if err := validateSyntheticTransitionFingerprint("08820d1258f24416d5dedda5e6567ec0a563dff7d0edcd596c0cad9ee6e5fb73"); err == nil {
		t.Fatal("recovered service accepted for source-only transition")
	}
}
