package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/materialblob"
	"garden.local/architecture/internal/productledger"
	"garden.local/architecture/internal/store"
)

// ProductScopedResourceObservation discloses exactly selected Materials and
// Product-owned contribution assertions under separately scoped grants. It
// does not confer authority to inspect a contribution's remote target.
type ProductScopedResourceObservation struct {
	Verifier              auth.RequestAuthenticator
	People, Product       *store.PostgresStore
	Tenant                string
	MaterialRoot          string
	Now                   func() time.Time
	CheckCredential       func(context.Context, auth.Principal, time.Time) error
	CheckConnection       func(context.Context, auth.Principal, string, string, time.Time) error
	CheckProductAuthority func(context.Context, *store.PostgresStore, string) error
}

func (s ProductScopedResourceObservation) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	content := r.URL.Path == "/v1/product-material-content-observation"
	contribution := r.URL.Path == "/v1/product-contribution-observation"
	if r.Method != http.MethodGet || (r.URL.Path != "/v1/product-material-observation" && !content && !contribution) || (content && s.MaterialRoot == "") || s.Verifier == nil || s.People == nil || s.Product == nil || s.Tenant == "" || s.Now == nil || s.CheckCredential == nil || s.CheckConnection == nil || s.CheckProductAuthority == nil {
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
	resourceKey, authorityKey := "material", "material_authority"
	if contribution {
		resourceKey, authorityKey = "relationship", "relationship_authority"
	}
	product, node, material, nodeAuthority, materialAuthority, purpose := one("product"), one("node"), one(resourceKey), one("node_authority"), one(authorityKey), one("purpose")
	connections := r.Header.Values("Garden-Connection")
	if len(q) != 6 || product == "" || node == "" || material == "" || nodeAuthority == "" || materialAuthority == "" || purpose == "" || len(connections) != 1 || connections[0] == "" || len(connections[0]) > 200 {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	ctx, err := s.Verifier.AuthenticateRequest(r, "ledger.observe-product:product")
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
	var nodeGrant, materialGrant governance.Grant
	check := func() error {
		now := s.Now().UTC()
		if principal.ExpiresAt <= now.Unix() {
			return governance.ErrProductObservationDenied
		}
		if e := s.CheckCredential(ctx, principal, now); e != nil {
			return e
		}
		if e := s.CheckConnection(ctx, principal, connections[0], purpose, now); e != nil {
			return e
		}
		var e error
		nodeGrant, e = governance.ResolveProductObservationGrant(ctx, s.People, nodeAuthority, principal.Participant, product, purpose, now)
		if e != nil {
			return e
		}
		if contribution {
			materialGrant, e = governance.ResolveProductContributionObservationGrant(ctx, s.People, materialAuthority, principal.Participant, product, node, material, purpose, now)
		} else if content {
			materialGrant, e = governance.ResolveMaterialContentObservationGrant(ctx, s.People, materialAuthority, principal.Participant, product, node, material, purpose, now)
		} else {
			materialGrant, e = governance.ResolveMaterialMetadataObservationGrant(ctx, s.People, materialAuthority, principal.Participant, product, node, material, purpose, now)
		}
		return e
	}
	fail := func(e error) {
		if errors.Is(e, governance.ErrProductObservationDenied) || errors.Is(e, governance.ErrConnectionDenied) || errors.Is(e, productledger.ErrProductMemberNotVisible) || errors.Is(e, store.ErrEntityNotVisible) {
			http.Error(w, "restricted", http.StatusForbidden)
		} else {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		}
	}
	if err = check(); err != nil {
		fail(err)
		return
	}
	initialNode, initialMaterial := nodeGrant, materialGrant
	if err = s.CheckProductAuthority(ctx, s.Product, s.Tenant); err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	var position int64
	var output map[string]interface{}
	err = store.ReadSnapshot(ctx, s.Product.DB(), func(c context.Context) error {
		var e error
		position, e = s.Product.ResolveAsOf(c, domain.AsOf{})
		if e != nil {
			return e
		}
		tx, e := s.Product.OpenTx(c)
		if e != nil {
			return e
		}
		defer tx.Rollback()
		member, e := productledger.IsProductMember(c, tx, product, node, position)
		if e != nil {
			return e
		}
		if !member {
			return productledger.ErrProductMemberNotVisible
		}
		if nodeGrant.PolicyVersion == governance.ProductSubtreeObservationPolicyVersion {
			if len(nodeGrant.AllowedResources) != 1 {
				return errors.New("scope unavailable")
			}
			root := nodeGrant.AllowedResources[0]
			if len(nodeGrant.AllowedIncrements) == 0 && node != root {
				return productledger.ErrProductMemberNotVisible
			}
			within, e := productledger.IsProductSubtreeMember(c, tx, product, root, node, position)
			if e != nil {
				return e
			}
			if !within {
				return productledger.ErrProductMemberNotVisible
			}
		}
		if contribution {
			if node != product {
				return governance.ErrProductObservationDenied
			}
			n, err := tx.GetNode(c, material, position)
			if err != nil {
				return err
			}
			if n == nil || n.Meta["ledger_id"] != "product" || n.Meta["resource_type"] != "product-contribution" || n.Meta["schema_version"] != "1.0.0" {
				return governance.ErrProductObservationDenied
			}
			data, ok := n.Meta["data"].(map[string]interface{})
			if !ok || data["type"] != "contributes-to" {
				return errors.New("contribution unavailable")
			}
			from, okFrom := data["from"].(map[string]interface{})
			to, okTo := data["to"].(map[string]interface{})
			if !okFrom || !okTo || len(from) != 3 || len(to) != 3 || from["tenant"] != s.Tenant || from["ledger"] != "product" || from["id"] != product || to["ledger"] != "organisation" {
				return errors.New("contribution unavailable")
			}
			targetTenant, okTenant := to["tenant"].(string)
			targetID, okID := to["id"].(string)
			if !okTenant || !okID || strings.TrimSpace(targetTenant) == "" || strings.TrimSpace(targetID) == "" || len(targetTenant) > 512 || len(targetID) > 512 {
				return errors.New("contribution unavailable")
			}
			output = map[string]interface{}{"id": n.ID, "type": "contributes-to", "from": map[string]string{"tenant": s.Tenant, "ledger": "product", "id": product}, "to": map[string]string{"tenant": targetTenant, "ledger": "organisation", "id": targetID}}
			for _, field := range []string{"effectiveFrom", "effectiveUntil"} {
				if v, exists := data[field]; exists {
					str, ok := v.(string)
					if !ok {
						return errors.New("contribution unavailable")
					}
					if _, err := time.Parse(time.RFC3339Nano, str); err != nil {
						return errors.New("contribution unavailable")
					}
					output[field] = str
				}
			}
			return nil
		}
		m, e := tx.GetMaterial(c, material, position)
		if e != nil {
			return e
		}
		if m == nil || m.ID != material || m.NodeID != node {
			return governance.ErrProductObservationDenied
		}
		output = map[string]interface{}{"id": m.ID, "node": m.NodeID}
		if content {
			const prefix = "garden-material://sha256/"
			if !strings.HasPrefix(m.ContentRef, prefix) || m.Hash == nil || m.ByteSize == nil {
				return errors.New("Material bytes unavailable")
			}
			digest := strings.TrimPrefix(m.ContentRef, prefix)
			if *m.Hash != "sha256:"+digest {
				return errors.New("Material bytes unavailable")
			}
			data, err := materialblob.Read(s.MaterialRoot, digest)
			if err != nil || int64(len(data)) != *m.ByteSize {
				return errors.New("Material bytes unavailable")
			}
			output["content_base64"] = data
			return nil
		}
		if title, ok := m.Meta["title"].(string); ok && strings.TrimSpace(title) != "" && len(title) <= 512 {
			output["title"] = title
		}
		if m.MediaType != nil && len(*m.MediaType) <= 512 {
			output["media_type"] = *m.MediaType
		}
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
	if nodeGrant.PolicyVersion != initialNode.PolicyVersion || nodeGrant.TargetResource != initialNode.TargetResource || nodeGrant.Purpose != initialNode.Purpose || nodeGrant.RecordedPosition < initialNode.RecordedPosition || !slices.Equal(nodeGrant.AllowedResources, initialNode.AllowedResources) || !slices.Equal(nodeGrant.AllowedIncrements, initialNode.AllowedIncrements) || materialGrant.RecordedPosition < initialMaterial.RecordedPosition || materialGrant.PolicyVersion != initialMaterial.PolicyVersion || !slices.Equal(materialGrant.AllowedResources, initialMaterial.AllowedResources) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	resultKey, grantKey, policyKey, initialKey, finalKey := "material", "material_grant", "material_policy", "material_initial_position", "material_final_position"
	if contribution {
		resultKey, grantKey, policyKey, initialKey, finalKey = "relationship", "relationship_grant", "relationship_policy", "relationship_initial_position", "relationship_final_position"
	}
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"tenant": s.Tenant, "ledger": "product", "participant": principal.Participant, "position": position, resultKey: output, "disclosure": map[string]interface{}{"authority_ledger": "people", "node_grant": nodeAuthority, "node_policy": nodeGrant.PolicyVersion, grantKey: materialAuthority, policyKey: materialGrant.PolicyVersion, "purpose": purpose, "node_initial_position": initialNode.RecordedPosition, "node_final_position": nodeGrant.RecordedPosition, initialKey: initialMaterial.RecordedPosition, finalKey: materialGrant.RecordedPosition}})
}
