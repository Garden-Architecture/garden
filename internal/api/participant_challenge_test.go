package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
)

func TestParticipantChallengeIsBoundedAndSingleUse(t *testing.T) {
	challenges := auth.NewChallenges(time.Now)
	handler := ParticipantChallenge{Challenges: challenges}
	out := httptest.NewRecorder()
	handler.ServeHTTP(out, httptest.NewRequest(http.MethodGet, "/v1/auth/participant-challenge", nil))
	var body map[string]string
	if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &body) != nil || len(body["challenge"]) != 43 || out.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("invalid challenge response")
	}
	if err := challenges.Consume(body["challenge"]); err != nil {
		t.Fatal(err)
	}
	if err := challenges.Consume(body["challenge"]); err == nil {
		t.Fatal("challenge replay accepted")
	}
	denied := httptest.NewRecorder()
	handler.ServeHTTP(denied, httptest.NewRequest(http.MethodPost, "/v1/auth/participant-challenge", nil))
	if denied.Code != http.StatusNotFound {
		t.Fatal("unexpected challenge method accepted")
	}
}
