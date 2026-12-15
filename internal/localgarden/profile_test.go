package localgarden

import "testing"

func TestNamedGardenIdentitiesAreDistinctAndSafe(t *testing.T) {
	a, err := Named("candidate")
	if err != nil {
		t.Fatal(err)
	}
	b, err := Named("other")
	if err != nil {
		t.Fatal(err)
	}
	if a.Database == b.Database || a.Tenant == b.Tenant || a.Issuer == b.Issuer || a.OwnerDirectory == b.OwnerDirectory || a.ServiceDirectory == b.ServiceDirectory || a.TLSDirectory == b.TLSDirectory {
		t.Fatal("independent names share an identity or storage path")
	}
	if a.Tenant == "garden.architecture" || a.Database == "garden_architecture_local" || a.Tenant == "garden.synthetic" {
		t.Fatal("named profile overlaps an existing Garden")
	}
	for _, invalid := range []string{"", "../old", "A", "a-b", "a_b", "123", "abcdefghijklmn"} {
		if _, err := Named(invalid); err == nil {
			t.Fatalf("accepted unsafe name %q", invalid)
		}
	}
}
