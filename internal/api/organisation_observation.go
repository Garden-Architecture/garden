package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/store"
)

// OrganisationObservation discloses only an explicitly authorised Goal. It
// exposes no relationships, Material, history or general Ledger access.
type OrganisationObservation struct {
	Verifier                   auth.RequestAuthenticator
	People, Organisation       *store.PostgresStore
	Tenant                     string
	Now                        func() time.Time
	CheckCredential            func(context.Context, auth.Principal, time.Time) error
	CheckConnection            func(context.Context, auth.Principal, string, string, time.Time) error
	CheckOrganisationAuthority func(context.Context, *store.PostgresStore, string) error
}

func (s OrganisationObservation) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet || r.URL.Path != "/v1/organisation-observation" || s.Verifier == nil || s.People == nil || s.Organisation == nil || s.Tenant == "" || s.Now == nil || s.CheckCredential == nil || s.CheckConnection == nil || s.CheckOrganisationAuthority == nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	q := r.URL.Query()
	one := func(k string) string {
		v := q[k]
		if len(v) != 1 || v[0] == "" || len(v[0]) > 512 {
			return ""
		}
		return v[0]
	}
	id, authority, purpose := one("node"), one("authority"), one("purpose")
	connections := r.Header.Values("Garden-Connection")
	if len(q) != 3 || id == "" || authority == "" || purpose == "" || len(connections) != 1 || connections[0] == "" || len(connections[0]) > 200 {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	ctx, err := s.Verifier.AuthenticateRequest(r, "ledger.observe-entity:organisation")
	if err != nil || ctx == nil {
		if errors.Is(err, auth.ErrAuthenticationUnavailable) {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		} else if errors.Is(err, auth.ErrIdentityBindingDenied) {
			http.Error(w, "restricted", http.StatusForbidden)
		} else {
			http.Error(w, "unauthenticated", http.StatusUnauthorized)
		}
		return
	}
	principal, ok := auth.FromContext(ctx)
	if !ok || principal.Tenant != s.Tenant || principal.Participant == "" {
		http.Error(w, "restricted", http.StatusForbidden)
		return
	}
	var observationGrant governance.Grant
	check := func() error {
		now := s.Now().UTC()
		if principal.ExpiresAt <= now.Unix() {
			return governance.ErrProductObservationDenied
		}
		if err := s.CheckCredential(ctx, principal, now); err != nil {
			return err
		}
		if err := s.CheckConnection(ctx, principal, connections[0], purpose, now); err != nil {
			return err
		}
		grant, err := governance.ResolveOrganisationEntityObservationGrant(ctx, s.People, authority, principal.Participant, id, purpose, now)
		if err == nil {
			observationGrant = grant
		}
		return err
	}
	fail := func(err error) {
		if errors.Is(err, governance.ErrProductObservationDenied) || errors.Is(err, governance.ErrConnectionDenied) || errors.Is(err, store.ErrEntityNotVisible) {
			http.Error(w, "restricted", http.StatusForbidden)
		} else {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		}
	}
	if err = check(); err != nil {
		fail(err)
		return
	}
	checkedGrant := observationGrant
	if err = s.CheckOrganisationAuthority(ctx, s.Organisation, s.Tenant); err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	var position int64
	var result map[string]interface{}
	err = store.ReadSnapshot(ctx, s.Organisation.DB(), func(c context.Context) error {
		var e error
		position, e = s.Organisation.ResolveAsOf(c, domain.AsOf{})
		if e != nil {
			return e
		}
		tx, e := s.Organisation.OpenTx(c)
		if e != nil {
			return e
		}
		defer tx.Rollback()
		n, e := tx.GetNode(c, id, position)
		if e != nil {
			return e
		}
		if n == nil || n.ID != id || n.Title == "" || n.Meta["ledger_id"] != "organisation" || n.Meta["resource_type"] != "organisation-goal" {
			return governance.ErrProductObservationDenied
		}
		data, ok := n.Meta["data"].(map[string]interface{})
		if !ok {
			return errors.New("goal unavailable")
		}
		attributes := map[string]interface{}{}
		for _, k := range []string{"outcome", "description"} {
			if v, ok := data[k].(string); ok && strings.TrimSpace(v) != "" {
				attributes[k] = v
			}
		}
		result = map[string]interface{}{"id": n.ID, "name": n.Title, "type": "organisation-goal", "attributes": attributes}
		return nil
	})
	if err != nil {
		fail(err)
		return
	}
	if err = check(); err != nil {
		fail(err)
		return
	}
	if observationGrant.PolicyVersion != checkedGrant.PolicyVersion || observationGrant.TargetResource != checkedGrant.TargetResource || observationGrant.Purpose != checkedGrant.Purpose || observationGrant.RecordedPosition < checkedGrant.RecordedPosition {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	disclosure := observationDisclosure{AuthorityLedger: "people", Grant: authority, Policy: observationGrant.PolicyVersion, Purpose: purpose, InitialPosition: checkedGrant.RecordedPosition, FinalPosition: observationGrant.RecordedPosition}
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"tenant": s.Tenant, "ledger": "organisation", "participant": principal.Participant, "position": position, "node": result, "disclosure": disclosure})
}
