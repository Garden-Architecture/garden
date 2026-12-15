// Package localgarden derives isolated local identities from an explicit name.
// A profile identifies a Garden; it does not provision, authorize or prove it.
package localgarden

import (
	"fmt"
	"regexp"
)

type Profile struct {
	Name, Database, Tenant, Issuer, Audience       string
	OwnerDirectory, ServiceDirectory, TLSDirectory string
}

var namePattern = regexp.MustCompile(`^[a-z][a-z0-9]{0,11}$`)

// Named identities have their own namespace and never select either legacy
// local profile. Constraining the name also prevents path and SQL injection.
func Named(name string) (Profile, error) {
	if !namePattern.MatchString(name) {
		return Profile{}, fmt.Errorf("local Garden name must be 1–12 lowercase letters or digits and start with a letter")
	}
	return Profile{
		Name:             name,
		Database:         "garden_named_" + name,
		Tenant:           "garden.named." + name,
		Issuer:           "local-garden-" + name + "-issuer",
		Audience:         "garden-local-" + name,
		OwnerDirectory:   ".garden-owner-named-" + name,
		ServiceDirectory: ".garden-service-named-" + name,
		TLSDirectory:     ".garden-tls-named-" + name,
	}, nil
}
