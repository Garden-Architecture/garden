package auth

import (
	"errors"
	"time"
)

// AlgorithmPolicy is a resolved, versioned policy snapshot. It does not
// establish authority or prove that a historical key remains trustworthy.
// Callers must resolve the applicable governed policy and its current status.
type AlgorithmPolicy struct {
	Version         string
	EffectiveFrom   time.Time
	EffectiveUntil  time.Time
	Revoked         bool
	TokenAlgorithms []string
	ProofAlgorithms []string
	// ParticipantAlgorithms governs participant-held credential signatures.
	// It is intentionally separate from issuer token and DPoP proof policy.
	ParticipantAlgorithms []string
}

// CheckTokenAlgorithm fails closed when policy is missing, inactive or does
// not explicitly permit the verified token's algorithm. Historical review
// additionally requires key status and compromise evidence at the relevant time.
func (p AlgorithmPolicy) CheckTokenAlgorithm(algorithm string, at time.Time) error {
	return p.checkAlgorithm(p.TokenAlgorithms, algorithm, at)
}

// CheckProofAlgorithm requires a separate explicit policy for proof keys.
func (p AlgorithmPolicy) CheckProofAlgorithm(algorithm string, at time.Time) error {
	return p.checkAlgorithm(p.ProofAlgorithms, algorithm, at)
}

// CheckParticipantAlgorithm requires an explicit policy for participant-held
// signature keys. Missing or unapproved algorithms fail closed.
func (p AlgorithmPolicy) CheckParticipantAlgorithm(algorithm string, at time.Time) error {
	return p.checkAlgorithm(p.ParticipantAlgorithms, algorithm, at)
}

func (p AlgorithmPolicy) checkAlgorithm(algorithms []string, algorithm string, at time.Time) error {
	if p.Version == "" || p.Revoked || p.EffectiveFrom.IsZero() || p.EffectiveUntil.IsZero() || !p.EffectiveUntil.After(p.EffectiveFrom) || at.IsZero() || at.Before(p.EffectiveFrom) || !at.Before(p.EffectiveUntil) || algorithm == "" {
		return errors.New("authentication algorithm policy unavailable or inactive")
	}
	seen := make(map[string]bool, len(algorithms))
	allowed := false
	for _, candidate := range algorithms {
		if candidate == "" || seen[candidate] {
			return errors.New("invalid authentication algorithm policy")
		}
		seen[candidate] = true
		if candidate == algorithm {
			allowed = true
		}
	}
	if !allowed {
		return errors.New("authentication algorithm denied")
	}
	return nil
}
