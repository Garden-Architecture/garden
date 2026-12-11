// Package coordination reports cross-Ledger steps without claiming distributed atomicity.
package coordination

import (
	"context"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/kernel"
)

type Executor interface {
	Apply(context.Context, kernel.ApplyRequest) (*domain.Operation, error)
}
type Result struct {
	EffectStatus, ObservationStatus string
	Operation                       *domain.Operation
	Err                             error
}

// ApplyAndObserve records neither approval nor outcome itself. The observer
// must actually inspect the effect and write any resulting evidence in its
// owning Ledger. A failed observation never erases or repeats an applied effect.
func ApplyAndObserve(ctx context.Context, executor Executor, req kernel.ApplyRequest, observe func(context.Context, *domain.Operation) error) Result {
	if executor == nil || observe == nil {
		return Result{EffectStatus: "not-attempted", ObservationStatus: "not-attempted"}
	}
	op, err := executor.Apply(ctx, req)
	if err != nil {
		return Result{EffectStatus: "unknown", ObservationStatus: "not-attempted", Err: err}
	}
	if err = observe(ctx, op); err != nil {
		return Result{EffectStatus: "confirmed", ObservationStatus: "unresolved", Operation: op, Err: err}
	}
	return Result{EffectStatus: "confirmed", ObservationStatus: "recorded", Operation: op}
}
