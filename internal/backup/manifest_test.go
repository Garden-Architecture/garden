package backup

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"
	"time"
)

func testCertificate(t *testing.T) (*x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, private
}

func TestSignedManifestDetectsTampering(t *testing.T) {
	signer, key := testCertificate(t)
	recipient, _ := testCertificate(t)
	heads := []LedgerHead{{"people", 7}, {"product", 12}, {"decision", 3}}
	ciphertext := []byte("synthetic encrypted fixture")
	signed, err := Sign(bytes.NewReader(ciphertext), recipient, signer, key, time.Now(), heads)
	if err != nil {
		t.Fatal(err)
	}
	if err = Verify(bytes.NewReader(ciphertext), signed, recipient, signer, certificateDigest(signer)); err != nil {
		t.Fatal(err)
	}
	if err = Verify(bytes.NewReader([]byte("modified ciphertext")), signed, recipient, signer, certificateDigest(signer)); err == nil {
		t.Fatal("modified ciphertext accepted")
	}
	changed := signed
	changed.Manifest.Heads = append([]LedgerHead(nil), signed.Manifest.Heads...)
	changed.Manifest.Heads[0].Position++
	if err = Verify(bytes.NewReader(ciphertext), changed, recipient, signer, certificateDigest(signer)); err == nil {
		t.Fatal("modified ledger position accepted")
	}
	other, otherKey := testCertificate(t)
	if err = Verify(bytes.NewReader(ciphertext), signed, recipient, other, certificateDigest(signer)); err == nil {
		t.Fatal("untrusted signer accepted")
	}
	forged, err := Sign(bytes.NewReader(ciphertext), recipient, other, otherKey, time.Now(), heads)
	if err != nil {
		t.Fatal(err)
	}
	if err = Verify(bytes.NewReader(ciphertext), forged, recipient, other, certificateDigest(signer)); err == nil {
		t.Fatal("self-selected attacker signer accepted")
	}
	if err = Verify(bytes.NewReader(ciphertext[:4]), signed, recipient, signer, certificateDigest(signer)); err == nil {
		t.Fatal("truncated ciphertext accepted")
	}
}

func TestManifestProfileIsolation(t *testing.T) {
	signer, key := testCertificate(t)
	recipient, _ := testCertificate(t)
	heads := []LedgerHead{{"people", 1}, {"product", 2}, {"decision", 3}}
	data := []byte("encrypted fixture")
	signed, err := SignForTenant(bytes.NewReader(data), recipient, signer, key, time.Now(), heads, "garden.architecture")
	if err != nil {
		t.Fatal(err)
	}
	fp := certificateDigest(signer)
	if err = VerifyForTenant(bytes.NewReader(data), signed, recipient, signer, fp, "garden.architecture"); err != nil {
		t.Fatal(err)
	}
	if err = Verify(bytes.NewReader(data), signed, recipient, signer, fp); err == nil {
		t.Fatal("operational backup accepted as synthetic")
	}
	changed := signed
	changed.Manifest.Tenant = "garden.synthetic"
	if err = Verify(bytes.NewReader(data), changed, recipient, signer, fp); err == nil {
		t.Fatal("relabelled operational backup accepted")
	}
	if _, err = SignForTenant(bytes.NewReader(data), recipient, signer, key, time.Now(), heads, "other"); err == nil {
		t.Fatal("unknown tenant accepted")
	}
}

func TestNamedManifestBindsOrganisationAndTenant(t *testing.T) {
	signer, key := testCertificate(t)
	recipient, _ := testCertificate(t)
	heads := []LedgerHead{{"people", 1}, {"product", 2}, {"decision", 3}, {"organisation", 4}}
	data := []byte("synthetic ciphertext")
	signed, err := SignForTenant(bytes.NewReader(data), recipient, signer, key, time.Now(), heads, "garden.named.candidate")
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := certificateDigest(signer)
	if err = VerifyForTenant(bytes.NewReader(data), signed, recipient, signer, fingerprint, "garden.named.candidate"); err != nil {
		t.Fatal(err)
	}
	if err = VerifyForTenant(bytes.NewReader(data), signed, recipient, signer, fingerprint, "garden.named.other"); err == nil {
		t.Fatal("wrong Garden accepted")
	}
	changed := signed
	changed.Manifest.Heads = append([]LedgerHead(nil), signed.Manifest.Heads[:3]...)
	if err = VerifyForTenant(bytes.NewReader(data), changed, recipient, signer, fingerprint, "garden.named.candidate"); err == nil {
		t.Fatal("missing Organisation history accepted")
	}
	heads[3].Ledger = "product"
	if _, err = SignForTenant(bytes.NewReader(data), recipient, signer, key, time.Now(), heads, "garden.named.candidate"); err == nil {
		t.Fatal("duplicate Ledger accepted")
	}
}

func TestSignedMaterialAvailabilityCannotBeConcealed(t *testing.T) {
	signer, key := testCertificate(t)
	recipient, _ := testCertificate(t)
	heads := []LedgerHead{{"people", 1}, {"product", 2}, {"decision", 3}}
	data := []byte("synthetic ciphertext")
	availability := &MaterialAvailability{LocalReferences: 15, Available: 0, Missing: 15}
	signed, err := SignForTenantWithAvailability(bytes.NewReader(data), recipient, signer, key, time.Now(), heads, "garden.named.candidate", availability)
	if err != nil {
		t.Fatal(err)
	}
	if err = VerifyForTenant(bytes.NewReader(data), signed, recipient, signer, certificateDigest(signer), "garden.named.candidate"); err != nil {
		t.Fatal(err)
	}
	changed := signed
	changed.Manifest.MaterialAvailability = &MaterialAvailability{LocalReferences: 15, Available: 15, Missing: 0}
	if err = VerifyForTenant(bytes.NewReader(data), changed, recipient, signer, certificateDigest(signer), "garden.named.candidate"); err == nil {
		t.Fatal("concealed missing bytes accepted")
	}
	if _, err = SignForTenantWithAvailability(bytes.NewReader(data), recipient, signer, key, time.Now(), heads, "garden.named.candidate", &MaterialAvailability{LocalReferences: 15, Available: 1, Missing: 15}); err == nil {
		t.Fatal("inconsistent availability accepted")
	}
}
