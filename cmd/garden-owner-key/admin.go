package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"garden.local/architecture/internal/auth"
)

// This request is supplied by the owner; no remote party can choose the
// certificate or the administrative endpoint on the owner's behalf.
type adminCallRequest struct {
	Service         string          `json:"service"`
	CertificateFile string          `json:"certificate_file"`
	Endpoint        string          `json:"endpoint"`
	Tenant          string          `json:"tenant"`
	Issuer          string          `json:"issuer"`
	Audience        string          `json:"audience"`
	Subject         string          `json:"subject"`
	Participant     string          `json:"participant"`
	ManagerGrant    string          `json:"manager_grant,omitempty"`
	RecordID        string          `json:"record_id,omitempty"`
	NodeID          string          `json:"node_id,omitempty"`
	LinkID          string          `json:"link_id,omitempty"`
	Payload         json.RawMessage `json:"payload"`
}

func localService(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() == "127.0.0.1" && u.Port() != "" && u.User == nil && u.Path == "" && u.RawQuery == "" && u.Fragment == ""
}

func pinnedTransport(path string) (*http.Transport, error) {
	certificate, err := os.ReadFile(path)
	if err != nil || len(certificate) > 65536 {
		return nil, fmt.Errorf("trusted service certificate unavailable")
	}
	block, rest := pem.Decode(certificate)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("invalid trusted service certificate")
	}
	pinned, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("invalid trusted service certificate")
	}
	roots := x509.NewCertPool()
	roots.AddCert(pinned)
	return &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13, VerifyConnection: func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 || !bytes.Equal(state.PeerCertificates[0].Raw, pinned.Raw) {
			return fmt.Errorf("service certificate mismatch")
		}
		return nil
	}}, Proxy: nil}, nil
}

func callAdmin(ctx context.Context, key ed25519.PrivateKey, input io.Reader, now time.Time) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(input, 16385))
	if err != nil || len(body) > 16384 {
		return nil, fmt.Errorf("invalid admin request")
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	var request adminCallRequest
	if d.Decode(&request) != nil {
		return nil, fmt.Errorf("invalid admin request")
	}
	var extra interface{}
	if d.Decode(&extra) != io.EOF {
		return nil, fmt.Errorf("invalid admin request")
	}
	if !localService(request.Service) || (request.Endpoint != "/v1/administration/credentials" && request.Endpoint != "/v1/administration/grants" && request.Endpoint != "/v1/administration/connections" && request.Endpoint != "/v1/administration/participants" && request.Endpoint != "/v1/administration/authentication-policies" && request.Endpoint != "/v1/administration/foundation" && request.Endpoint != "/v1/administration/approvals" && request.Endpoint != "/v1/administration/authority" && request.Endpoint != "/v1/administration/authority-history" && request.Endpoint != "/v1/administration/approval" && request.Endpoint != "/v1/administration/organisation-onboarding" && request.Endpoint != "/v1/administration/organisation-onboarding?mode=inspect" && request.Endpoint != "/v1/administration/organisation-foundation") {
		return nil, fmt.Errorf("invalid local administrative service")
	}
	read := request.Endpoint == "/v1/administration/authority" || request.Endpoint == "/v1/administration/authority-history" || request.Endpoint == "/v1/administration/approval"
	history := request.Endpoint == "/v1/administration/authority-history"
	if request.CertificateFile == "" || request.Tenant == "" || request.Issuer == "" || request.Audience == "" || request.Subject == "" || request.Participant == "" || (read && request.ManagerGrant == "") || (read && !history && request.RecordID == "") || (history && request.NodeID == "") || (history && strings.HasPrefix(request.NodeID, "connection:") != (request.LinkID != "")) || (!read && (len(request.Payload) == 0 || !json.Valid(request.Payload))) {
		return nil, fmt.Errorf("invalid admin request")
	}
	transport, err := pinnedTransport(request.CertificateFile)
	if err != nil {
		return nil, err
	}
	defer transport.CloseIdleConnections()
	scopes := []string{"people.grant"}
	if request.Endpoint == "/v1/administration/foundation" || request.Endpoint == "/v1/administration/organisation-foundation" {
		scopes = append(scopes, "garden.genesis")
	}
	if request.Endpoint == "/v1/administration/approvals" || request.Endpoint == "/v1/administration/approval" {
		scopes = []string{"decision.approve"}
	}
	p := auth.Principal{CredentialID: "owner:administration", Subject: request.Subject, Participant: request.Participant, Tenant: request.Tenant, Issuer: request.Issuer, Audience: request.Audience, Scopes: scopes, IssuedAt: now.Unix(), ExpiresAt: now.Add(3 * time.Minute).Unix()}
	token, err := auth.SignEd25519(p, key)
	if err != nil {
		return nil, fmt.Errorf("owner signing unavailable")
	}
	method, target := http.MethodPost, request.Service+request.Endpoint
	if read {
		method = http.MethodGet
		if history {
			values := url.Values{"manager_grant": []string{request.ManagerGrant}, "node_id": []string{request.NodeID}}
			if request.LinkID != "" {
				values.Set("link_id", request.LinkID)
			}
			target += "?" + values.Encode()
		} else {
			grantParameter := "manager_grant"
			if request.Endpoint == "/v1/administration/approval" {
				grantParameter = "approval_grant"
			}
			values := url.Values{grantParameter: []string{request.ManagerGrant}, "id": []string{request.RecordID}}
			target += "?" + values.Encode()
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(request.Payload))
	if err != nil {
		return nil, fmt.Errorf("invalid administrative request")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return fmt.Errorf("redirect refused") }}
	response, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("administrative service unavailable or untrusted")
	}
	defer response.Body.Close()
	result, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil || response.StatusCode != http.StatusOK || !json.Valid(result) || strings.TrimSpace(string(result)) == "null" {
		return nil, fmt.Errorf("administrative result unavailable or rejected")
	}
	return result, nil
}
