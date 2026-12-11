// Package ownerbackup encrypts synthetic owner key material for offline
// recovery. It does not transfer keys off-host or establish Ledger authority.
package ownerbackup

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"time"
)

const iterations = 600000
const domain = "garden.synthetic.owner-key-backup.v1"

type Material struct {
	IssuerKey           string `json:"issuer_key"`
	RecoveryKey         string `json:"recovery_key"`
	RecoveryCertificate string `json:"recovery_certificate"`
}
type Identity struct {
	IssuerSHA256   string `json:"issuer_sha256"`
	RecoverySHA256 string `json:"recovery_sha256"`
}
type Header struct {
	Version    string    `json:"version"`
	Profile    string    `json:"profile,omitempty"`
	KDF        string    `json:"kdf"`
	Iterations int       `json:"iterations"`
	Salt       string    `json:"salt"`
	Nonce      string    `json:"nonce"`
	CreatedAt  time.Time `json:"created_at"`
	Identity   Identity  `json:"identity"`
}
type Envelope struct {
	Header     Header `json:"header"`
	Ciphertext string `json:"ciphertext"`
}

func inspect(m Material) (Identity, error) {
	var id Identity
	issuer, e := base64.StdEncoding.DecodeString(m.IssuerKey)
	if e != nil || len(issuer) != ed25519.PrivateKeySize {
		return id, fmt.Errorf("issuer key unavailable")
	}
	private := ed25519.PrivateKey(issuer)
	derived := ed25519.NewKeyFromSeed(private.Seed())
	if !private.Equal(derived) {
		return id, fmt.Errorf("issuer key invalid")
	}
	keyBlock, keyRest := pem.Decode([]byte(m.RecoveryKey))
	certBlock, certRest := pem.Decode([]byte(m.RecoveryCertificate))
	if keyBlock == nil || keyBlock.Type != "PRIVATE KEY" || len(bytes.TrimSpace(keyRest)) != 0 || certBlock == nil || certBlock.Type != "CERTIFICATE" || len(bytes.TrimSpace(certRest)) != 0 {
		return id, fmt.Errorf("recovery identity unavailable")
	}
	parsed, e := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if e != nil {
		return id, fmt.Errorf("recovery identity invalid")
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() < 3072 || key.Validate() != nil {
		return id, fmt.Errorf("recovery key invalid")
	}
	cert, e := x509.ParseCertificate(certBlock.Bytes)
	if e != nil {
		return id, fmt.Errorf("recovery certificate invalid")
	}
	public, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || !public.Equal(&key.PublicKey) {
		return id, fmt.Errorf("recovery key mismatch")
	}
	a := sha256.Sum256(private.Public().(ed25519.PublicKey))
	b := sha256.Sum256(cert.Raw)
	id.IssuerSHA256 = hex.EncodeToString(a[:])
	id.RecoverySHA256 = hex.EncodeToString(b[:])
	return id, nil
}
func associated(h Header) ([]byte, error) {
	b, e := json.Marshal(h)
	if e != nil {
		return nil, e
	}
	signatureDomain := domain
	if h.Profile == "architecture-local" {
		signatureDomain = "garden.architecture.owner-key-backup.v1"
	}
	return append([]byte(signatureDomain+"\n"), b...), nil
}
func Seal(m Material, password string, now time.Time) (Envelope, error) {
	return SealForProfile(m, password, now, "synthetic")
}

func SealForProfile(m Material, password string, now time.Time, profile string) (Envelope, error) {
	var out Envelope
	if (profile != "synthetic" && profile != "architecture-local") || len(password) < 12 || len(password) > 1024 || now.IsZero() {
		return out, fmt.Errorf("backup passphrase must have 12 to 1024 bytes")
	}
	id, e := inspect(m)
	if e != nil {
		return out, e
	}
	var salt [32]byte
	var nonce [12]byte
	if _, e = rand.Read(salt[:]); e != nil {
		return out, e
	}
	if _, e = rand.Read(nonce[:]); e != nil {
		return out, e
	}
	h := Header{Version: "1", KDF: "PBKDF2-HMAC-SHA256", Iterations: iterations, Salt: base64.RawStdEncoding.EncodeToString(salt[:]), Nonce: base64.RawStdEncoding.EncodeToString(nonce[:]), CreatedAt: now.UTC(), Identity: id}
	if profile == "architecture-local" {
		h.Profile = profile
	}
	derived, e := pbkdf2.Key(sha256.New, password, salt[:], iterations, 32)
	if e != nil {
		return out, e
	}
	defer clear(derived)
	block, e := aes.NewCipher(derived)
	if e != nil {
		return out, e
	}
	gcm, e := cipher.NewGCM(block)
	if e != nil {
		return out, e
	}
	plaintext, e := json.Marshal(m)
	if e != nil {
		return out, e
	}
	defer clear(plaintext)
	aad, e := associated(h)
	if e != nil {
		return out, e
	}
	return Envelope{Header: h, Ciphertext: base64.RawStdEncoding.EncodeToString(gcm.Seal(nil, nonce[:], plaintext, aad))}, nil
}
func Open(e Envelope, password string) (Material, Identity, error) {
	return OpenForProfile(e, password, "synthetic")
}

func OpenForProfile(e Envelope, password, profile string) (Material, Identity, error) {
	var empty Material
	var id Identity
	h := e.Header
	if (profile != "synthetic" && profile != "architecture-local") || (profile == "synthetic" && h.Profile != "") || (profile == "architecture-local" && h.Profile != profile) || len(password) < 12 || len(password) > 1024 || h.Version != "1" || h.KDF != "PBKDF2-HMAC-SHA256" || h.Iterations != iterations || h.CreatedAt.IsZero() {
		return empty, id, fmt.Errorf("owner backup unavailable")
	}
	salt, err := base64.RawStdEncoding.DecodeString(h.Salt)
	if err != nil || len(salt) != 32 {
		return empty, id, fmt.Errorf("owner backup invalid")
	}
	nonce, err := base64.RawStdEncoding.DecodeString(h.Nonce)
	if err != nil || len(nonce) != 12 {
		return empty, id, fmt.Errorf("owner backup invalid")
	}
	ciphertext, err := base64.RawStdEncoding.DecodeString(e.Ciphertext)
	if err != nil || len(ciphertext) > 65536 || len(ciphertext) < 16 {
		return empty, id, fmt.Errorf("owner backup invalid")
	}
	derived, err := pbkdf2.Key(sha256.New, password, salt, iterations, 32)
	if err != nil {
		return empty, id, err
	}
	defer clear(derived)
	block, err := aes.NewCipher(derived)
	if err != nil {
		return empty, id, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return empty, id, err
	}
	aad, err := associated(h)
	if err != nil {
		return empty, id, err
	}
	data, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return empty, id, fmt.Errorf("owner backup authentication failed")
	}
	defer clear(data)
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&empty) != nil {
		return Material{}, id, fmt.Errorf("owner backup invalid")
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return Material{}, id, fmt.Errorf("owner backup invalid")
	}
	id, err = inspect(empty)
	if err != nil || id != h.Identity {
		return Material{}, Identity{}, fmt.Errorf("owner backup identity mismatch")
	}
	return empty, id, nil
}
