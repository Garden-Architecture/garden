package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/productledger"
	"garden.local/architecture/internal/store"
)

// ProductObservation is an opt-in experimental read boundary. It is not
// installed by the production composition. No caller may use it without real
// authentication, current credential and Trusted Connection checks, a scoped
// People grant and an independently authoritative Product Ledger. Checks at
// separate Ledger positions are observations, not cross-Ledger atomicity.
type ProductObservation struct {
	Verifier              auth.RequestAuthenticator
	People, Product       *store.PostgresStore
	Tenant                string
	Now                   func() time.Time
	CheckCredential       func(context.Context, auth.Principal, time.Time) error
	CheckConnection       func(context.Context, auth.Principal, string, string, time.Time) error
	CheckProductAuthority func(context.Context, *store.PostgresStore, string) error
}

type productObservationNode struct {
	ID         string                 `json:"id"`
	Name       string                 `json:"name"`
	Type       string                 `json:"type"`
	Attributes map[string]interface{} `json:"attributes,omitempty"`
}

type productObservationResponse struct {
	Tenant      string                   `json:"tenant"`
	Ledger      string                   `json:"ledger"`
	Participant string                   `json:"participant"`
	Position    int64                    `json:"position"`
	Node        productObservationNode   `json:"node"`
	Children    []productObservationNode `json:"children"`
	Complete    bool                     `json:"complete"`
	Disclosure  *observationDisclosure   `json:"disclosure,omitempty"`
}

// observationDisclosure records source-qualified authority observations;
// the People and target Ledger positions are not a global ordering.
type observationDisclosure struct {
	AuthorityLedger string `json:"authority_ledger"`
	Grant           string `json:"grant"`
	Policy          string `json:"policy"`
	Purpose         string `json:"purpose"`
	InitialPosition int64  `json:"initial_position"`
	FinalPosition   int64  `json:"final_position"`
}

func observationNode(n *domain.Node, summary bool) (productObservationNode, error) {
	if n == nil || n.ID == "" || n.Title == "" || n.Meta["ledger_id"] != "product" {
		return productObservationNode{}, errors.New("node unavailable")
	}
	kind, _ := n.Meta["resource_type"].(string)
	if kind != "product" && kind != "goal" && kind != "job" && kind != "work-item" {
		return productObservationNode{}, errors.New("unsupported node")
	}
	out := productObservationNode{ID: n.ID, Name: n.Title, Type: kind}
	if summary {
		return out, nil
	}
	data, ok := n.Meta["data"].(map[string]interface{})
	if !ok {
		return productObservationNode{}, errors.New("node data unavailable")
	}
	out.Attributes = map[string]interface{}{}
	for _, key := range []string{"description", "purpose", "outcome", "status"} {
		if v, ok := data[key].(string); ok && strings.TrimSpace(v) != "" {
			out.Attributes[key] = v
		}
	}
	if criteria, ok := data["acceptanceCriteria"].([]interface{}); ok {
		values := make([]string, 0, len(criteria))
		for _, v := range criteria {
			s, ok := v.(string)
			if !ok {
				return productObservationNode{}, errors.New("invalid criteria")
			}
			values = append(values, s)
		}
		out.Attributes["acceptanceCriteria"] = values
	}
	if job, ok := data["jobToBeDone"].(string); ok && job != "" {
		out.Attributes["jobToBeDone"] = job
	} else if job, ok := data["jobToBeDone"].(map[string]interface{}); ok {
		safe := map[string]string{}
		for _, key := range []string{"actor", "situation", "motivation", "expectedOutcome"} {
			if v, ok := job[key].(string); ok && v != "" {
				safe[key] = v
			}
		}
		out.Attributes["jobToBeDone"] = safe
	}
	// Snapshot metadata may carry portable status and criteria. Other metadata,
	// Materials and non-structural relationships are not implicitly disclosed.
	if metadata, ok := data["snapshotMetadata"].(map[string]interface{}); ok {
		if _, exists := out.Attributes["status"]; !exists {
			if v, ok := metadata["status"].(string); ok && strings.TrimSpace(v) != "" {
				out.Attributes["status"] = v
			}
		}
		if _, exists := out.Attributes["acceptanceCriteria"]; !exists {
			if values, ok := metadata["acceptanceCriteria"].([]interface{}); ok {
				safe := make([]string, 0, len(values))
				for _, v := range values {
					s, ok := v.(string)
					if !ok {
						return productObservationNode{}, errors.New("invalid criteria")
					}
					safe = append(safe, s)
				}
				out.Attributes["acceptanceCriteria"] = safe
			}
		}
	}
	return out, nil
}

// ServeHTTP only supports bounded GET navigation. In particular it has no
// Apply, Plan, Material-content, arbitrary relationship or Ledger-wide route.
func (s ProductObservation) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet || r.URL.Path != "/v1/product-observation" || s.Verifier == nil || s.People == nil || s.Product == nil || s.Tenant == "" || s.Now == nil || s.CheckCredential == nil || s.CheckConnection == nil || s.CheckProductAuthority == nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	query := r.URL.Query()
	if len(query) != 4 {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	one := func(key string) string {
		v := query[key]
		if len(v) != 1 || v[0] == "" || len(v[0]) > 512 {
			return ""
		}
		return v[0]
	}
	productID, nodeID, authority, purpose := one("product"), one("node"), one("authority"), one("purpose")
	connections := r.Header.Values("Garden-Connection")
	if productID == "" || nodeID == "" || authority == "" || purpose == "" || len(connections) != 1 || connections[0] == "" || len(connections[0]) > 200 {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	ctx, err := s.Verifier.AuthenticateRequest(r, "ledger.observe-product:product")
	if err != nil || ctx == nil {
		if errors.Is(err, auth.ErrIdentityBindingDenied) {
			http.Error(w, "restricted", http.StatusForbidden)
		} else if errors.Is(err, auth.ErrAuthenticationUnavailable) {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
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
		grant, err := governance.ResolveProductObservationGrant(ctx, s.People, authority, principal.Participant, productID, purpose, now)
		if err == nil {
			observationGrant = grant
		}
		return err
	}
	fail := func(err error) {
		if errors.Is(err, governance.ErrProductObservationDenied) || errors.Is(err, governance.ErrConnectionDenied) || errors.Is(err, productledger.ErrProductMemberNotVisible) {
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
	if err = s.CheckProductAuthority(ctx, s.Product, s.Tenant); err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	var out productObservationResponse
	err = store.ReadSnapshot(ctx, s.Product.DB(), func(c context.Context) error {
		tx, e := s.Product.OpenTx(c)
		if e != nil {
			return e
		}
		defer tx.Rollback()
		position, e := s.Product.ResolveAsOf(c, domain.AsOf{})
		if e != nil {
			return e
		}
		member, e := productledger.IsProductMember(c, tx, productID, nodeID, position)
		if e != nil {
			return e
		}
		if !member {
			return productledger.ErrProductMemberNotVisible
		}
		allowChildren := true
		if observationGrant.PolicyVersion == governance.ProductSubtreeObservationPolicyVersion {
			if len(observationGrant.AllowedResources) != 1 {
				return errors.New("observation scope unavailable")
			}
			root := observationGrant.AllowedResources[0]
			allowChildren = len(observationGrant.AllowedIncrements) == 1 && observationGrant.AllowedIncrements[0] == "contains"
			if !allowChildren && nodeID != root {
				return productledger.ErrProductMemberNotVisible
			}
			within, e := productledger.IsProductSubtreeMember(c, tx, productID, root, nodeID, position)
			if e != nil {
				return e
			}
			if !within {
				return productledger.ErrProductMemberNotVisible
			}
		}
		n, e := tx.GetNode(c, nodeID, position)
		if e != nil {
			return e
		}
		node, e := observationNode(n, false)
		if e != nil {
			return e
		}
		if !allowChildren {
			out = productObservationResponse{Tenant: s.Tenant, Ledger: "product", Participant: principal.Participant, Position: position, Node: node, Children: []productObservationNode{}, Complete: false}
			return nil
		}
		typeContains := "contains"
		links, e := tx.GetLinksFrom(c, nodeID, nil, &typeContains, position)
		if e != nil {
			return e
		}
		sort.Slice(links, func(i, j int) bool { return links[i].ToNodeID < links[j].ToNodeID })
		children := make([]productObservationNode, 0)
		seen := map[string]bool{}
		complete := true
		for _, link := range links {
			if link.Type != "contains" || link.FromNodeID != nodeID || link.ToNodeID == "" || seen[link.ToNodeID] {
				return errors.New("invalid Product hierarchy")
			}
			seen[link.ToNodeID] = true
			if len(children) >= 100 {
				complete = false
				break
			}
			member, e = productledger.IsProductMember(c, tx, productID, link.ToNodeID, position)
			if e != nil {
				return e
			}
			if !member {
				return errors.New("invalid Product hierarchy")
			}
			child, e := tx.GetNode(c, link.ToNodeID, position)
			if e != nil {
				return e
			}
			safe, e := observationNode(child, true)
			if e != nil {
				return e
			}
			children = append(children, safe)
		}
		out = productObservationResponse{Tenant: s.Tenant, Ledger: "product", Participant: principal.Participant, Position: position, Node: node, Children: children, Complete: complete}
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
	if observationGrant.PolicyVersion != checkedGrant.PolicyVersion || observationGrant.TargetResource != checkedGrant.TargetResource || observationGrant.Purpose != checkedGrant.Purpose || observationGrant.RecordedPosition < checkedGrant.RecordedPosition || !slices.Equal(observationGrant.AllowedResources, checkedGrant.AllowedResources) || !slices.Equal(observationGrant.AllowedIncrements, checkedGrant.AllowedIncrements) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	out.Disclosure = &observationDisclosure{AuthorityLedger: "people", Grant: authority, Policy: observationGrant.PolicyVersion, Purpose: purpose, InitialPosition: checkedGrant.RecordedPosition, FinalPosition: observationGrant.RecordedPosition}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
