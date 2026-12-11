package api

import (
	"encoding/json"
	"net/http"

	"garden.local/architecture/internal/auth"
)

// ParticipantChallenge issues a short-lived nonce, not authority or identity.
type ParticipantChallenge struct{ Challenges *auth.Challenges }

func (s ParticipantChallenge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet || r.URL.Path != "/v1/auth/participant-challenge" || s.Challenges == nil {
		http.NotFound(w, r)
		return
	}
	challenge, err := s.Challenges.Issue()
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"challenge": challenge})
}
