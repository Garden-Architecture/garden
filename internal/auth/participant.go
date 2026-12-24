package auth

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

const (
	ParticipantAlgorithmEd25519 = "Ed25519"
	ParticipantAlgorithmMLDSA65 = "ML-DSA-65"
)

// ParticipantKey is an explicitly algorithm-qualified participant public key.
// The fingerprint is the SHA-256 digest of the canonical public-key encoding;
// the algorithm identifier is recorded separately and must also match.
type ParticipantKey struct {
	Algorithm   string
	PublicKey   []byte
	Fingerprint string
}

// NormalizeParticipantPublicKey validates a supported participant signature
// algorithm and its canonical public-key encoding. Unknown algorithms fail
// closed; this function is not an algorithm-policy decision.
func NormalizeParticipantPublicKey(algorithm string, raw []byte) (ParticipantKey, error) {
	switch algorithm {
	case ParticipantAlgorithmEd25519:
		if len(raw) != ed25519.PublicKeySize {
			return ParticipantKey{}, errors.New("invalid Ed25519 participant public key")
		}
	case ParticipantAlgorithmMLDSA65:
		if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw); err != nil {
			return ParticipantKey{}, errors.New("invalid ML-DSA-65 participant public key")
		}
	default:
		return ParticipantKey{}, errors.New("unsupported participant signature algorithm")
	}
	digest := sha256.Sum256(raw)
	return ParticipantKey{Algorithm: algorithm, PublicKey: append([]byte(nil), raw...), Fingerprint: hex.EncodeToString(digest[:])}, nil
}

// VerifyParticipantSignature verifies a participant-held signature using the
// explicitly identified algorithm. There is no algorithm fallback.
func VerifyParticipantSignature(algorithm string, publicKey, message, signature []byte) error {
	key, err := NormalizeParticipantPublicKey(algorithm, publicKey)
	if err != nil {
		return err
	}
	switch key.Algorithm {
	case ParticipantAlgorithmEd25519:
		if !ed25519.Verify(ed25519.PublicKey(key.PublicKey), message, signature) {
			return errors.New("invalid participant signature")
		}
		return nil
	case ParticipantAlgorithmMLDSA65:
		public, err := mldsa.NewPublicKey(mldsa.MLDSA65(), key.PublicKey)
		if err != nil {
			return errors.New("invalid participant signature")
		}
		if err := mldsa.Verify(public, message, signature, nil); err != nil {
			return errors.New("invalid participant signature")
		}
		return nil
	default:
		return errors.New("unsupported participant signature algorithm")
	}
}

// SignParticipant signs a participant credential or proof with an explicitly
// selected algorithm. Ed25519 private keys are the standard 64-byte encoding;
// ML-DSA-65 private keys are the 32-byte FIPS 204 seed.
func SignParticipant(algorithm string, privateKey, message []byte) ([]byte, error) {
	switch algorithm {
	case ParticipantAlgorithmEd25519:
		if len(privateKey) != ed25519.PrivateKeySize {
			return nil, errors.New("invalid Ed25519 participant private key")
		}
		return ed25519.Sign(ed25519.PrivateKey(privateKey), message), nil
	case ParticipantAlgorithmMLDSA65:
		if len(privateKey) != mldsa.PrivateKeySize {
			return nil, errors.New("invalid ML-DSA-65 participant private key")
		}
		private, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), privateKey)
		if err != nil {
			return nil, fmt.Errorf("invalid ML-DSA-65 participant private key")
		}
		return private.Sign(nil, message, nil)
	default:
		return nil, errors.New("unsupported participant signature algorithm")
	}
}

// SignParticipantCredential frames a participant-held proof using the same
// base64url(JSON).base64url(signature) encoding as issuer credentials, while
// selecting the algorithm explicitly from the binding. There is no fallback.
func SignParticipantCredential(p Principal, algorithm string, privateKey []byte) (string, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	body := base64.RawURLEncoding.EncodeToString(data)
	signature, err := SignParticipant(algorithm, privateKey, []byte(body))
	if err != nil {
		return "", err
	}
	return body + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}
