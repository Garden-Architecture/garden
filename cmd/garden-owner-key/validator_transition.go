package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"time"

	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/productledger"
)

const syntheticSourceFingerprint = "8928ebc47c58431f098fdf58e6bca4a21574cec0c6cc59f680d0ea3f402f4012"

func validateSyntheticTransitionFingerprint(fingerprint string) error {
	if fingerprint != syntheticSourceFingerprint {
		return fmt.Errorf("refusing non-source synthetic service identity")
	}
	return nil
}

// syntheticValidatorTransition establishes separate, short-lived owner
// authority and executes only the fixed synthetic Product v1-to-v3 plan.
// Existing setup, seed and recovery participant state is never replaced.
func syntheticValidatorTransition(ctx context.Context, dir, service, cert, fingerprint string, key ed25519.PrivateKey, now time.Time) (domain.Operation, error) {
	var op domain.Operation
	const setupName = "synthetic-validator-setup.json"
	const tokenName = "synthetic-validator-owner-token"
	const stateName = "synthetic-validator-transition.json"
	if err := setupOwnerNamed(ctx, dir, service, cert, fingerprint, key, now, setupName, tokenName); err != nil {
		return op, err
	}
	intents := []domain.Intent{{Kind: domain.IntentActivateValidator, Payload: map[string]interface{}{"from": productledger.ValidatorID, "to": productledger.SelectedVersionValidatorID}}}
	if err := executeSyntheticNamed(ctx, dir, service, cert, fingerprint, key, now, setupName, tokenName, stateName, intents); err != nil {
		return op, err
	}
	state, err := loadNamedSeed(dir, stateName)
	if err != nil {
		return op, err
	}
	if !state.EffectConfirmed || json.Unmarshal(state.EffectEvidence, &op) != nil || op.ValidatorID != productledger.ValidatorID || !validExactSyntheticPlan(state.Plan, intents) || !validSeedEffect(state.EffectEvidence, state) {
		return domain.Operation{}, fmt.Errorf("recorded validator transition conflicts")
	}
	return op, nil
}
