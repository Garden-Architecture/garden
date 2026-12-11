// Package replayguard provides a neutral shared result for replay stores and
// request verifiers without coupling the persistence layer to authentication.
package replayguard

import "errors"

// ErrReplay indicates that the proof was previously accepted; other errors
// mean replay protection is unavailable, not that a replay was established.
var ErrReplay = errors.New("proof replay")
