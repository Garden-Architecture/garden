// Package backup binds an encrypted synthetic Garden archive to a trusted
// service identity and declared Ledger positions. Encryption and a consistent
// snapshot must be provided separately; this package is not a backup system.
package backup

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"garden.local/architecture/internal/localgarden"
)

type LedgerHead struct {
	Ledger   string `json:"ledger"`
	Position int64  `json:"position"`
}

// MaterialAvailability records unavailable local bytes at capture. References
// remain in Ledger history; a positive Missing count means an incomplete backup.
type MaterialAvailability struct {
	LocalReferences int `json:"local_references"`
	Available       int `json:"available"`
	Missing         int `json:"missing"`
}
type Manifest struct {
	Version              string                `json:"version"`
	Tenant               string                `json:"tenant"`
	CapturedAt           time.Time             `json:"captured_at"`
	RecipientSHA256      string                `json:"recipient_sha256"`
	SignerSHA256         string                `json:"signer_sha256"`
	CipherSHA256         string                `json:"cipher_sha256"`
	CipherBytes          int64                 `json:"cipher_bytes"`
	Heads                []LedgerHead          `json:"heads"`
	MaterialAvailability *MaterialAvailability `json:"material_availability,omitempty"`
}
type SignedManifest struct {
	Manifest  Manifest `json:"manifest"`
	Signature string   `json:"signature"`
}

func certificateDigest(cert *x509.Certificate) string {
	d := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(d[:])
}
func cipherDigest(source io.Reader) (string, int64, error) {
	h := sha256.New()
	n, err := io.Copy(h, source)
	return hex.EncodeToString(h.Sum(nil)), n, err
}
func validHeads(heads []LedgerHead) bool {
	if len(heads) != 3 && len(heads) != 4 {
		return false
	}
	names := make([]string, 0, len(heads))
	for _, head := range heads {
		names = append(names, head.Ledger)
	}
	sort.Strings(names)
	if names[0] != "decision" || (len(names) == 3 && (names[1] != "people" || names[2] != "product")) || (len(names) == 4 && (names[1] != "organisation" || names[2] != "people" || names[3] != "product")) {
		return false
	}
	for _, h := range heads {
		if h.Position < 0 {
			return false
		}
	}
	return true
}
func signedBytes(m Manifest) ([]byte, error) {
	b, e := json.Marshal(m)
	if e != nil {
		return nil, e
	}
	domain := "garden.synthetic.backup.manifest.v1\n"
	if m.Tenant == "garden.architecture" {
		domain = "garden.architecture.backup.manifest.v1\n"
	} else if strings.HasPrefix(m.Tenant, "garden.named.") {
		domain = "garden.named.backup.manifest.v1\n"
	}
	return append([]byte(domain), b...), nil
}

func validTenant(tenant string) bool {
	if tenant == "garden.synthetic" || tenant == "garden.architecture" {
		return true
	}
	name, ok := strings.CutPrefix(tenant, "garden.named.")
	if !ok {
		return false
	}
	p, err := localgarden.Named(name)
	return err == nil && p.Tenant == tenant
}

// Sign binds ciphertext and the declared capture metadata. It does not prove
// that the supplied positions match the archive or that the snapshot is atomic.
func Sign(ciphertext io.Reader, recipient, signer *x509.Certificate, private ed25519.PrivateKey, captured time.Time, heads []LedgerHead) (SignedManifest, error) {
	return SignForTenant(ciphertext, recipient, signer, private, captured, heads, "garden.synthetic")
}

func SignForTenant(ciphertext io.Reader, recipient, signer *x509.Certificate, private ed25519.PrivateKey, captured time.Time, heads []LedgerHead, tenant string) (SignedManifest, error) {
	return SignForTenantWithAvailability(ciphertext, recipient, signer, private, captured, heads, tenant, nil)
}

func validMaterialAvailability(v *MaterialAvailability) bool {
	return v == nil || (v.LocalReferences >= 0 && v.Available >= 0 && v.Missing >= 0 && v.Available+v.Missing == v.LocalReferences)
}

func SignForTenantWithAvailability(ciphertext io.Reader, recipient, signer *x509.Certificate, private ed25519.PrivateKey, captured time.Time, heads []LedgerHead, tenant string, availability *MaterialAvailability) (SignedManifest, error) {
	var out SignedManifest
	if !validTenant(tenant) || ciphertext == nil || recipient == nil || signer == nil || len(private) != ed25519.PrivateKeySize || captured.IsZero() || !validHeads(heads) || !validMaterialAvailability(availability) {
		return out, fmt.Errorf("invalid backup manifest inputs")
	}
	if captured.Before(recipient.NotBefore) || !captured.Before(recipient.NotAfter) || captured.Before(signer.NotBefore) || !captured.Before(signer.NotAfter) {
		return out, fmt.Errorf("backup certificate outside validity")
	}
	pub, ok := signer.PublicKey.(ed25519.PublicKey)
	if !ok || !pub.Equal(private.Public()) {
		return out, fmt.Errorf("backup signer mismatch")
	}
	digest, n, err := cipherDigest(io.LimitReader(ciphertext, (1<<34)+1))
	if err != nil || n <= 0 || n > 1<<34 {
		return out, fmt.Errorf("ciphertext unavailable")
	}
	out.Manifest = Manifest{Version: "1", Tenant: tenant, CapturedAt: captured.UTC(), RecipientSHA256: certificateDigest(recipient), SignerSHA256: certificateDigest(signer), CipherSHA256: digest, CipherBytes: n, Heads: append([]LedgerHead(nil), heads...), MaterialAvailability: availability}
	data, err := signedBytes(out.Manifest)
	if err != nil {
		return SignedManifest{}, err
	}
	out.Signature = hex.EncodeToString(ed25519.Sign(private, data))
	return out, nil
}

// Verify rejects an untrusted signer, recipient, changed metadata or ciphertext.
// Successful verification is not evidence that the archive can be restored.
func verifyManifest(signed SignedManifest, recipient, signer *x509.Certificate, expectedSigner string) error {
	return verifyManifestForTenant(signed, recipient, signer, expectedSigner, "garden.synthetic")
}

func verifyManifestForTenant(signed SignedManifest, recipient, signer *x509.Certificate, expectedSigner, tenant string) error {
	m := signed.Manifest
	if recipient == nil || signer == nil || expectedSigner == "" || m.Version != "1" || !validTenant(tenant) || m.Tenant != tenant || m.CapturedAt.IsZero() || !validHeads(m.Heads) || !validMaterialAvailability(m.MaterialAvailability) || m.RecipientSHA256 != certificateDigest(recipient) || m.SignerSHA256 != certificateDigest(signer) || m.SignerSHA256 != expectedSigner || m.CipherBytes <= 0 || m.CipherBytes > 1<<34 {
		return fmt.Errorf("backup manifest denied")
	}
	pub, ok := signer.PublicKey.(ed25519.PublicKey)
	if !ok {
		return fmt.Errorf("backup signer unavailable")
	}
	signature, err := hex.DecodeString(signed.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return fmt.Errorf("invalid backup signature")
	}
	data, err := signedBytes(m)
	if err != nil || !ed25519.Verify(pub, data, signature) {
		return fmt.Errorf("backup signature denied")
	}
	return nil
}

func Verify(ciphertext io.Reader, signed SignedManifest, recipient, signer *x509.Certificate, expectedSigner string) error {
	return VerifyForTenant(ciphertext, signed, recipient, signer, expectedSigner, "garden.synthetic")
}

func VerifyForTenant(ciphertext io.Reader, signed SignedManifest, recipient, signer *x509.Certificate, expectedSigner, tenant string) error {
	if ciphertext == nil {
		return fmt.Errorf("backup ciphertext unavailable")
	}
	if err := verifyManifestForTenant(signed, recipient, signer, expectedSigner, tenant); err != nil {
		return err
	}
	m := signed.Manifest
	digest, n, err := cipherDigest(ciphertext)
	if err != nil || n != m.CipherBytes || digest != m.CipherSHA256 {
		return fmt.Errorf("backup ciphertext mismatch")
	}
	return nil
}
