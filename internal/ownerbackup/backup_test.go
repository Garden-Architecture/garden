package ownerbackup

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func TestAuthenticatedOwnerKeyBackupRoundTrip(t *testing.T) {
	_, issuer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageKeyEncipherment}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &recovery.PublicKey, recovery)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(recovery)
	if err != nil {
		t.Fatal(err)
	}
	m := Material{IssuerKey: base64.StdEncoding.EncodeToString(issuer), RecoveryKey: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})), RecoveryCertificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}))}
	e, err := Seal(m, "synthetic test passphrase", now)
	if err != nil {
		t.Fatal(err)
	}
	recovered, id, err := Open(e, "synthetic test passphrase")
	if err != nil || recovered != m || id != e.Header.Identity {
		t.Fatal("owner key recovery mismatch")
	}
	if _, _, err = Open(e, "incorrect test passphrase"); err == nil {
		t.Fatal("incorrect passphrase accepted")
	}
	changed := e
	changed.Header.Identity.IssuerSHA256 = "forged"
	if _, _, err = Open(changed, "synthetic test passphrase"); err == nil {
		t.Fatal("forged identity accepted")
	}
	changed = e
	if changed.Ciphertext[0] == 'A' {
		changed.Ciphertext = "B" + changed.Ciphertext[1:]
	} else {
		changed.Ciphertext = "A" + changed.Ciphertext[1:]
	}
	if _, _, err = Open(changed, "synthetic test passphrase"); err == nil {
		t.Fatal("modified ciphertext accepted")
	}
	actual, err := SealForProfile(m, "synthetic test passphrase", now, "architecture-local")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = OpenForProfile(actual, "synthetic test passphrase", "architecture-local"); err != nil {
		t.Fatal(err)
	}
	if _, _, err = Open(actual, "synthetic test passphrase"); err == nil {
		t.Fatal("operational key backup accepted as synthetic")
	}
	changed = actual
	changed.Header.Profile = ""
	if _, _, err = Open(changed, "synthetic test passphrase"); err == nil {
		t.Fatal("relabelled owner backup accepted")
	}
	if _, err = Seal(m, "short", now); err == nil {
		t.Fatal("short passphrase accepted")
	}
}
