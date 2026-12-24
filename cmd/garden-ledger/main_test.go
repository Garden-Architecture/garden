package main

import "testing"

func TestBinaryEnvIsStrict(t *testing.T) {
	for _, test := range []struct {
		value   string
		want    bool
		wantErr bool
	}{
		{"", false, false},
		{"0", false, false},
		{"1", true, false},
		{"true", false, true},
		{"yes", false, true},
	} {
		t.Setenv("GARDEN_TEST_BINARY", test.value)
		got, err := binaryEnv("GARDEN_TEST_BINARY")
		if got != test.want || (err != nil) != test.wantErr {
			t.Errorf("value %q: got %v, %v", test.value, got, err)
		}
	}
}

func TestLocalOwnerProfileRejectsSigningAndContainerOverrides(t *testing.T) {
	for _, tc := range []struct {
		profile, mode, symmetric, public, container string
		wantError                                   bool
	}{
		{"local-owner", "legacy", "", "public", "", false},
		{"local-owner", "legacy", "secret", "", "", true},
		{"local-owner", "legacy", "secret", "public", "", true},
		{"local-owner", "legacy", "", "", "", true},
		{"local-owner", "legacy", "", "public", "synthetic-loopback-published", true},
		{"local-owner", "oidc", "", "public", "", false},
		{"local-owner", "oidc", "secret", "public", "", true},
		{"unknown", "legacy", "", "public", "", true},
		{"", "legacy", "synthetic", "", "synthetic-loopback-published", false},
		{"", "legacy", "", "", "", true},
		{"", "oidc", "", "", "", false},
		{"", "oidc", "secret", "", "", true},
		{"", "unknown", "", "public", "", true},
	} {
		err := validateOperationalProfile(tc.profile, tc.mode, tc.symmetric, tc.public, tc.container)
		if (err != nil) != tc.wantError {
			t.Errorf("profile %q: got error %v", tc.profile, err)
		}
	}
}

func TestHostedProfileRequiresAuthenticationConnectionAndTLS(t *testing.T) {
	if err := validateOperationalProfile("hosted", "oidc", "", "", ""); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ mode, secret, container string }{{"legacy", "", ""}, {"oidc", "secret", ""}, {"oidc", "", "synthetic-loopback-published"}} {
		if err := validateOperationalProfile("hosted", tc.mode, tc.secret, "", tc.container); err == nil {
			t.Fatal("unsafe hosted authentication accepted")
		}
	}
	if err := validateHostedSecurity("hosted", true, true, true, "https://issuer.example", "cert", "key"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		dpop, nonce, connection bool
		issuer, cert, key       string
	}{
		{false, true, true, "https://issuer.example", "cert", "key"}, {true, false, true, "https://issuer.example", "cert", "key"}, {true, true, false, "https://issuer.example", "cert", "key"},
		{true, true, true, "http://127.0.0.1:8080", "cert", "key"}, {true, true, true, "https://issuer.example", "", "key"}, {true, true, true, "https://issuer.example", "cert", ""},
	} {
		if err := validateHostedSecurity("hosted", tc.dpop, tc.nonce, tc.connection, tc.issuer, tc.cert, tc.key); err == nil {
			t.Fatal("hosted profile accepted missing security boundary")
		}
	}
}

func TestProductObservationRequiresIndependentAuthenticationAndConnection(t *testing.T) {
	for _, tc := range []struct {
		enabled    bool
		ledger     string
		connection bool
		mode       string
		public     bool
		allowed    bool
	}{
		{false, "organisation", false, "legacy", false, true},
		{true, "product", true, "oidc", false, true},
		{true, "product", true, "legacy", true, true},
		{true, "product", false, "oidc", false, false},
		{true, "product", true, "legacy", false, false},
		{true, "organisation", true, "oidc", false, false},
	} {
		if got := validateProductObservation(tc.enabled, tc.ledger, tc.connection, tc.mode, tc.public) == nil; got != tc.allowed {
			t.Errorf("observation configuration %+v: allowed %v", tc, got)
		}
	}
}
