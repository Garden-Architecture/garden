package auth

import "testing"

func TestIssuerQualifiedHumanSoftwareProfiles(t *testing.T) {
	human := IdentityProfile{Issuer: "https://issuer.example", Kind: "human"}
	software := IdentityProfile{Issuer: "https://issuer.example", Kind: "software"}
	h, err := human.Resolve(human.Issuer, VerifiedIdentityClaims{Subject: "same"})
	if err != nil {
		t.Fatal(err)
	}
	s, err := software.Resolve(software.Issuer, VerifiedIdentityClaims{Subject: "same", ClientID: "client", AuthorizedParty: "client"})
	if err != nil {
		t.Fatal(err)
	}
	if h == s || h.Kind == s.Kind {
		t.Fatal("human and software identities collided")
	}
	for _, claims := range []VerifiedIdentityClaims{{AuthorizedParty: "client"}, {Subject: "same", AuthorizedParty: "client"}, {Subject: "same", ClientID: "client", AuthorizedParty: "other"}, {Subject: "same", ClientID: " client"}} {
		if _, err := software.Resolve(software.Issuer, claims); err == nil {
			t.Fatalf("accepted ambiguous software identity: %+v", claims)
		}
	}
	if _, err := software.Resolve("https://other.example", VerifiedIdentityClaims{Subject: "same", ClientID: "client"}); err == nil {
		t.Fatal("issuer substitution accepted")
	}
}
