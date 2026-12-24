// garden-owner-key creates an Ed25519 issuer key in the owner account.
// It does not establish Ledger authority or issue participant credentials.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/localgarden"
)

func ownerHome() (string, error) {
	u, err := user.Lookup("garden-owner")
	if err != nil {
		return "", fmt.Errorf("owner account unavailable")
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil || os.Geteuid() != uid || os.Getuid() != uid {
		return "", fmt.Errorf("run directly as garden-owner")
	}
	if !filepath.IsAbs(u.HomeDir) {
		return "", fmt.Errorf("owner home unavailable")
	}
	return u.HomeDir, nil
}

func createKey(dir string) (string, error) {
	if err := os.Mkdir(dir, 0700); err != nil {
		return "", fmt.Errorf("owner key directory exists or cannot be created; existing data retained: %w", err)
	}
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	f, err := os.OpenFile(filepath.Join(dir, "issuer.key"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", err
	}
	if _, err = f.WriteString(base64.StdEncoding.EncodeToString(private) + "\n"); err != nil {
		f.Close()
		return "", err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return "", err
	}
	if err = f.Close(); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(pub), nil
}

func readKey(dir string) (ed25519.PrivateKey, error) {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return nil, fmt.Errorf("owner key directory unavailable or unsafe")
	}
	path := filepath.Join(dir, "issuer.key")
	info, err = os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return nil, fmt.Errorf("owner key unavailable or unsafe")
	}
	encoded, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	private, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil || len(private) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid owner key")
	}
	return ed25519.PrivateKey(private), nil
}

func publicKey(dir string) (string, error) {
	key, err := readKey(dir)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)), nil
}

// A signed token is not authority: the People Ledger must separately record a
// current matching credential and Garden Gate must enforce the actual effects.
func signRequest(dir string, input io.Reader, now time.Time, admin bool) (string, error) {
	body, err := io.ReadAll(io.LimitReader(input, 8193))
	if err != nil || len(body) > 8192 {
		return "", fmt.Errorf("invalid credential request")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var principal auth.Principal
	if err := decoder.Decode(&principal); err != nil {
		return "", fmt.Errorf("invalid credential request")
	}
	var extra interface{}
	if err := decoder.Decode(&extra); err != io.EOF {
		return "", fmt.Errorf("invalid credential request")
	}
	if principal.CredentialID == "" || principal.Subject == "" || principal.Participant == "" || principal.Tenant == "" || principal.Issuer == "" || principal.Audience == "" || len(principal.Scopes) == 0 || principal.IssuedAt > now.Unix() || principal.IssuedAt < now.Add(-5*time.Minute).Unix() || principal.ExpiresAt <= now.Unix() || principal.ExpiresAt > now.Add(time.Hour).Unix() {
		return "", fmt.Errorf("invalid or unbounded credential request")
	}
	seen := map[string]bool{}
	for _, scope := range principal.Scopes {
		allowed := !admin && (scope == "ledger.plan" || scope == "ledger.apply" || scope == "ledger.read:product" || scope == "ledger.audit-identities:product" || scope == "ledger.stage-material:product")
		if admin {
			allowed = scope == "people.grant" && principal.ExpiresAt <= now.Add(5*time.Minute).Unix()
		}
		if seen[scope] || !allowed {
			return "", fmt.Errorf("unsupported or duplicate credential scope")
		}
		seen[scope] = true
	}
	key, err := readKey(dir)
	if err != nil {
		return "", err
	}
	return auth.SignEd25519(principal, key)
}

// signArchitecturePlanRequest permits only the bounded owner plan credential.
// Its People Ledger authority must still be independently issued and checked.
func signArchitecturePlanRequest(dir string, input io.Reader, now time.Time) (string, error) {
	if tenant, _, _ := ownerProfile(dir); tenant != "garden.architecture" {
		return "", fmt.Errorf("architecture profile required")
	}
	body, err := io.ReadAll(io.LimitReader(input, 8193))
	if err != nil || len(body) > 8192 {
		return "", fmt.Errorf("invalid plan credential request")
	}
	var p auth.Principal
	if err = json.Unmarshal(body, &p); err != nil || !regexp.MustCompile(`^credential:architecture-plan-owner-[0-9a-f]{24}$`).MatchString(p.CredentialID) || p.Subject != "owner:local" || p.Participant != "person:owner" || p.Tenant != "garden.architecture" || p.Issuer != "local-architecture-issuer" || p.Audience != "garden-local-architecture" || p.Challenge != "" || len(p.Scopes) != 1 || p.Scopes[0] != "ledger.plan" || p.ExpiresAt > now.Add(15*time.Minute).Unix() {
		return "", fmt.Errorf("plan credential scope or lifetime conflicts")
	}
	return signRequest(dir, bytes.NewReader(body), now, false)
}

// signArchitectureImportRequest signs only a bounded owner import credential.
// Product-wide staging, application and read authority remains subject to the
// separately recorded People credential and Gate authorization.
func signArchitectureImportRequest(dir string, input io.Reader, now time.Time) (string, error) {
	if tenant, _, _ := ownerProfile(dir); tenant != "garden.architecture" {
		return "", fmt.Errorf("architecture profile required")
	}
	body, err := io.ReadAll(io.LimitReader(input, 8193))
	if err != nil || len(body) > 8192 {
		return "", fmt.Errorf("invalid import credential request")
	}
	var p auth.Principal
	if err = json.Unmarshal(body, &p); err != nil || !regexp.MustCompile(`^credential:architecture-import-owner-[0-9a-f]{24}$`).MatchString(p.CredentialID) || p.Subject != "owner:local" || p.Participant != "person:owner" || p.Tenant != "garden.architecture" || p.Issuer != "local-architecture-issuer" || p.Audience != "garden-local-architecture" || p.Challenge != "" || len(p.Scopes) != 3 || p.Scopes[0] != "ledger.stage-material:product" || p.Scopes[1] != "ledger.apply" || p.Scopes[2] != "ledger.read:product" || p.ExpiresAt > now.Add(15*time.Minute).Unix() || p.ExpiresAt-p.IssuedAt > int64((15*time.Minute)/time.Second) {
		return "", fmt.Errorf("import credential scope or lifetime conflicts")
	}
	return signRequest(dir, bytes.NewReader(body), now, false)
}

func run() error {
	if len(os.Args) > 1 && os.Args[1] == "organisation-executor" {
		return runOrganisationExecutor(os.Args)
	}
	if len(os.Args) > 1 && os.Args[1] == "organisation-planner" {
		return runOrganisationPlanner(os.Args)
	}
	if len(os.Args) > 1 && os.Args[1] == "organisation-observer" {
		return runOrganisationObserver(os.Args)
	}
	if len(os.Args) < 2 || (os.Args[1] != "init" && os.Args[1] != "public" && os.Args[1] != "public-raw" && os.Args[1] != "sign" && os.Args[1] != "architecture-plan-sign" && os.Args[1] != "architecture-import-sign" && os.Args[1] != "admin-sign" && os.Args[1] != "manage" && os.Args[1] != "bootstrap" && os.Args[1] != "setup" && os.Args[1] != "seed" && os.Args[1] != "participant" && os.Args[1] != "share" && os.Args[1] != "revoke-participant" && os.Args[1] != "renew-expired" && os.Args[1] != "recovery-init" && os.Args[1] != "recovery-public" && os.Args[1] != "recovery-open" && os.Args[1] != "recovery-participant" && os.Args[1] != "recovery-share" && os.Args[1] != "recovery-retry-share" && os.Args[1] != "recovery-renew-share" && os.Args[1] != "recovery-enroll-key" && os.Args[1] != "recovery-revoke-key" && os.Args[1] != "key-backup-create" && os.Args[1] != "key-backup-verify" && os.Args[1] != "key-backup-restore-test" && os.Args[1] != "key-backup-test-authority" && os.Args[1] != "key-backup-rehearse" && os.Args[1] != "validator-transition" && os.Args[1] != "source-enroll-key" && os.Args[1] != "architecture-enroll-key" && os.Args[1] != "architecture-renew-key" && os.Args[1] != "architecture-revoke-key" && os.Args[1] != "architecture-audit-credential" && os.Args[1] != "architecture-audit-identities" && os.Args[1] != "architecture-audit-revoke" && os.Args[1] != "organisation-onboarding-sign" && os.Args[1] != "organisation-credential-sign" && os.Args[1] != "organisation-onboarding") {
		return fmt.Errorf("unknown owner command")
	}
	if os.Args[1] == "share" && len(os.Args) != 6 {
		return fmt.Errorf("share requires service URL, certificate file, certificate SHA-256 and participant account")
	}
	if (os.Args[1] == "bootstrap" || os.Args[1] == "setup" || os.Args[1] == "seed" || os.Args[1] == "participant" || os.Args[1] == "revoke-participant" || os.Args[1] == "renew-expired" || os.Args[1] == "validator-transition" || os.Args[1] == "architecture-revoke-key" || os.Args[1] == "organisation-onboarding") && len(os.Args) != 5 {
		return fmt.Errorf("command requires service URL, certificate file and certificate SHA-256")
	}
	if (os.Args[1] == "recovery-participant" || os.Args[1] == "recovery-revoke-key") && len(os.Args) != 6 || os.Args[1] == "recovery-share" && len(os.Args) != 7 {
		return fmt.Errorf("recovery participant command requires service, certificate, fingerprint, recovery ID and, for sharing, participant account")
	}
	if (os.Args[1] == "recovery-retry-share" || os.Args[1] == "recovery-renew-share") && len(os.Args) != 8 {
		return fmt.Errorf("recovery retry requires service, certificate, fingerprint, recovery ID, attempt ID and participant account")
	}
	if (os.Args[1] == "architecture-audit-credential" || os.Args[1] == "architecture-audit-identities" || os.Args[1] == "architecture-audit-revoke") && len(os.Args) != 6 {
		return fmt.Errorf("architecture audit requires service, certificate, fingerprint and attempt ID")
	}
	if os.Args[1] == "architecture-renew-key" && (len(os.Args) != 10 || !regexp.MustCompile(`^[0-9a-f]{24}$`).MatchString(os.Args[9])) {
		return fmt.Errorf("architecture renewal requires service, certificate, fingerprint, public-key file, public-key SHA-256, Job scope, participant account and 24-hex attempt ID")
	}
	if os.Args[1] == "architecture-enroll-key" && len(os.Args) != 9 {
		return fmt.Errorf("architecture enrollment requires service, certificate, fingerprint, public-key file, public-key SHA-256, Job scope and participant account")
	}
	if os.Args[1] == "source-enroll-key" && len(os.Args) != 8 {
		return fmt.Errorf("source enrollment requires service, certificate, fingerprint, public-key file and SHA-256, and participant account")
	}
	if os.Args[1] == "recovery-enroll-key" && len(os.Args) != 10 {
		return fmt.Errorf("key enrollment requires service, certificate, fingerprint, recovery ID, public-key file and SHA-256, days and participant account")
	}
	if (os.Args[1] == "key-backup-create" || os.Args[1] == "key-backup-verify") && len(os.Args) != 3 || os.Args[1] == "key-backup-restore-test" && len(os.Args) != 4 {
		return fmt.Errorf("key backup command requires archive path and, for a restore test, isolated destination")
	}
	if os.Args[1] == "key-backup-rehearse" && len(os.Args) != 7 {
		return fmt.Errorf("backup rehearsal requires archive, isolated destination, service, certificate and fingerprint")
	}
	if os.Args[1] == "key-backup-test-authority" && len(os.Args) != 6 {
		return fmt.Errorf("authority test requires isolated recovery directory, service, certificate and fingerprint")
	}
	if os.Args[1] == "recovery-open" && len(os.Args) != 6 {
		return fmt.Errorf("recovery-open requires encrypted archive, manifest, service certificate and service certificate SHA-256")
	}
	if os.Args[1] != "bootstrap" && os.Args[1] != "setup" && os.Args[1] != "seed" && os.Args[1] != "participant" && os.Args[1] != "share" && os.Args[1] != "revoke-participant" && os.Args[1] != "renew-expired" && os.Args[1] != "recovery-open" && os.Args[1] != "recovery-participant" && os.Args[1] != "recovery-share" && os.Args[1] != "recovery-retry-share" && os.Args[1] != "recovery-renew-share" && os.Args[1] != "recovery-enroll-key" && os.Args[1] != "recovery-revoke-key" && os.Args[1] != "key-backup-create" && os.Args[1] != "key-backup-verify" && os.Args[1] != "key-backup-restore-test" && os.Args[1] != "key-backup-test-authority" && os.Args[1] != "key-backup-rehearse" && os.Args[1] != "validator-transition" && os.Args[1] != "source-enroll-key" && os.Args[1] != "architecture-enroll-key" && os.Args[1] != "architecture-renew-key" && os.Args[1] != "architecture-revoke-key" && os.Args[1] != "architecture-audit-credential" && os.Args[1] != "architecture-audit-identities" && os.Args[1] != "architecture-audit-revoke" && os.Args[1] != "organisation-onboarding" && len(os.Args) != 2 {
		return fmt.Errorf("unexpected arguments")
	}
	home, err := ownerHome()
	if err != nil {
		return err
	}
	dir := filepath.Join(home, ".garden-owner")
	tenant, issuer, audience := "garden.synthetic", "local-synthetic-issuer", "garden-local-synthetic"
	switch os.Getenv("GARDEN_LOCAL_PROFILE") {
	case "", "synthetic":
	case "architecture-local":
		dir = filepath.Join(home, ".garden-owner-architecture")
		tenant, issuer, audience = "garden.architecture", "local-architecture-issuer", "garden-local-architecture"
		switch os.Args[1] {
		case "init", "public", "public-raw", "manage", "architecture-plan-sign", "architecture-import-sign", "bootstrap", "setup", "recovery-init", "recovery-public", "recovery-open", "architecture-enroll-key", "architecture-renew-key", "architecture-revoke-key", "architecture-audit-credential", "architecture-audit-identities", "architecture-audit-revoke", "key-backup-create", "key-backup-verify", "key-backup-restore-test", "key-backup-test-authority":
		default:
			return fmt.Errorf("command is not available for architecture-local")
		}
	default:
		profile := os.Getenv("GARDEN_LOCAL_PROFILE")
		if !strings.HasPrefix(profile, "named:") {
			return fmt.Errorf("unsupported local profile")
		}
		named, e := localgarden.Named(strings.TrimPrefix(profile, "named:"))
		if e != nil {
			return e
		}
		dir = filepath.Join(home, named.OwnerDirectory)
		tenant, issuer, audience = named.Tenant, named.Issuer, named.Audience
		switch os.Args[1] {
		case "init", "public", "public-raw", "bootstrap", "setup", "manage", "recovery-init", "recovery-public", "recovery-open", "architecture-enroll-key", "architecture-renew-key", "architecture-revoke-key", "organisation-onboarding-sign", "organisation-credential-sign", "organisation-onboarding":
		default:
			return fmt.Errorf("command not yet supported for named Gardens")
		}
	}
	var public string
	if os.Args[1] == "key-backup-rehearse" {
		password, err := promptBackupPassphrase(true)
		if err != nil {
			return err
		}
		identity, err := rehearseOwnerBackup(context.Background(), home, dir, os.Args[2], os.Args[3], os.Args[4], os.Args[5], os.Args[6], password, time.Now())
		if err != nil {
			return err
		}
		fmt.Println("Synthetic owner key backup and recovered management authority verified; original keys retained.")
		fmt.Println("Encrypted backup:", os.Args[2])
		fmt.Println("Isolated recovery test:", os.Args[3])
		printOwnerBackupIdentity(identity)
		return nil
	}
	if os.Args[1] == "key-backup-test-authority" {
		profile := "synthetic"
		if tenant == "garden.architecture" {
			profile = "architecture-local"
		}
		if err := testRestoredOwnerAuthorityForProfile(context.Background(), home, os.Args[2], os.Args[3], os.Args[4], os.Args[5], profile, time.Now()); err != nil {
			return err
		}
		fmt.Println("Recovered owner key authenticated and confirmed current management authority; no Ledger change made.")
		return nil
	}
	if os.Args[1] == "key-backup-create" || os.Args[1] == "key-backup-verify" || os.Args[1] == "key-backup-restore-test" {
		password, err := promptBackupPassphrase(os.Args[1] == "key-backup-create")
		if err != nil {
			return err
		}
		if os.Args[1] == "key-backup-create" {
			profile := "synthetic"
			if tenant == "garden.architecture" {
				profile = "architecture-local"
			}
			identity, err := createOwnerBackupForProfile(dir, os.Args[2], password, time.Now(), profile)
			if err != nil {
				return err
			}
			fmt.Println("Encrypted owner key backup created:", os.Args[2])
			printOwnerBackupIdentity(identity)
			return nil
		}
		if os.Args[1] == "key-backup-verify" {
			profile := "synthetic"
			if tenant == "garden.architecture" {
				profile = "architecture-local"
			}
			_, identity, err := openOwnerBackupForProfile(os.Args[2], password, profile)
			if err != nil {
				return err
			}
			fmt.Println("Encrypted owner key backup authenticated.")
			printOwnerBackupIdentity(identity)
			return nil
		}
		profile := "synthetic"
		if tenant == "garden.architecture" {
			profile = "architecture-local"
		}
		identity, err := recoverOwnerBackupForProfile(home, os.Args[2], os.Args[3], password, profile)
		if err != nil {
			return err
		}
		fmt.Println("Isolated owner key recovery test created:", os.Args[3])
		printOwnerBackupIdentity(identity)
		return nil
	}
	if os.Args[1] == "recovery-open" {
		path, err := openRecoveryForTenant(context.Background(), dir, os.Args[2], os.Args[3], os.Args[4], os.Args[5], tenant)
		if err != nil {
			return err
		}
		fmt.Println("Verified Garden archive in protected owner account:", path)
		return nil
	} else if os.Args[1] == "recovery-init" {
		if _, err := readKey(dir); err != nil {
			return err
		}
		fingerprint, err := createRecoveryKey(dir, time.Now())
		if err != nil {
			return err
		}
		fmt.Println("Recovery certificate SHA-256:", fingerprint)
		return nil
	} else if os.Args[1] == "recovery-public" {
		path := filepath.Join(dir, "recovery", "recovery.crt")
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			return fmt.Errorf("recovery certificate unavailable")
		}
		data, err := os.ReadFile(path)
		if err != nil || len(data) > 65536 {
			return fmt.Errorf("recovery certificate unavailable")
		}
		_, err = os.Stdout.Write(data)
		return err
	} else if os.Args[1] == "organisation-onboarding" {
		key, err := readKey(dir)
		if err != nil {
			return err
		}
		state, op, err := ownerOrganisationOnboarding(context.Background(), dir, os.Args[2], os.Args[3], os.Args[4], os.Stdin, key, time.Now())
		if err != nil {
			return err
		}
		if state == "unknown" {
			fmt.Println("Outcome unknown; preserve the journal and do not resubmit.")
			return nil
		}
		fmt.Println("Organisation manager recorded; operation:", op.ID)
		return nil
	} else if os.Args[1] == "bootstrap" || os.Args[1] == "setup" || os.Args[1] == "seed" || os.Args[1] == "participant" || os.Args[1] == "share" || os.Args[1] == "revoke-participant" || os.Args[1] == "renew-expired" || os.Args[1] == "recovery-participant" || os.Args[1] == "recovery-share" || os.Args[1] == "recovery-retry-share" || os.Args[1] == "recovery-renew-share" || os.Args[1] == "recovery-enroll-key" || os.Args[1] == "recovery-revoke-key" || os.Args[1] == "validator-transition" || os.Args[1] == "source-enroll-key" || os.Args[1] == "architecture-enroll-key" || os.Args[1] == "architecture-renew-key" || os.Args[1] == "architecture-revoke-key" || os.Args[1] == "architecture-audit-credential" || os.Args[1] == "architecture-audit-identities" || os.Args[1] == "architecture-audit-revoke" {
		certificate, err := os.ReadFile(os.Args[3])
		if err != nil || len(certificate) > 65536 {
			return fmt.Errorf("service certificate unavailable")
		}
		block, rest := pem.Decode(certificate)
		if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
			return fmt.Errorf("invalid service certificate")
		}
		parsed, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("invalid service certificate")
		}
		digest := sha256.Sum256(parsed.Raw)
		if fmt.Sprintf("%x", digest) != os.Args[4] {
			return fmt.Errorf("service certificate fingerprint mismatch")
		}
		key, err := readKey(dir)
		if err != nil {
			return err
		}
		if os.Args[1] == "architecture-audit-revoke" {
			if err := revokeArchitectureAuditCredential(context.Background(), dir, os.Args[2], os.Args[3], os.Args[4], os.Args[5], key, time.Now()); err != nil {
				return err
			}
			fmt.Println("Owner audit credential revoked; authority history retained.")
			return nil
		}
		if os.Args[1] == "architecture-audit-identities" {
			result, err := auditArchitectureIdentities(context.Background(), dir, os.Args[2], os.Args[3], os.Args[4], os.Args[5], key, os.Stdin, time.Now())
			if err != nil {
				return err
			}
			conflicts := 0
			for _, entry := range result.Entries {
				if entry.SeenInHistory {
					conflicts++
				}
			}
			fmt.Fprintf(os.Stderr, "Identity audit: tenant=%s ledger=%s position=%d candidates=%d conflicts=%d; excluded-scope HTTP statuses: read=%d plan=%d apply=%d material-stage=%d.\n", result.Authority.Tenant, result.Authority.Ledger, result.Position, len(result.Entries), conflicts, result.ScopeProbes["read"], result.ScopeProbes["plan"], result.ScopeProbes["apply"], result.ScopeProbes["material-stage"])
			return json.NewEncoder(os.Stdout).Encode(result)
		}
		if os.Args[1] == "architecture-audit-credential" {
			name, err := prepareArchitectureAuditCredential(context.Background(), dir, os.Args[2], os.Args[3], os.Args[4], os.Args[5], key, time.Now())
			if err != nil {
				return err
			}
			fmt.Println("Owner audit-only credential prepared in protected account:", name)
			return nil
		}
		if os.Args[1] == "validator-transition" {
			if err := validateSyntheticTransitionFingerprint(os.Args[4]); err != nil {
				return err
			}
			op, err := syntheticValidatorTransition(context.Background(), dir, os.Args[2], os.Args[3], os.Args[4], key, time.Now())
			if err != nil {
				return err
			}
			fmt.Printf("Synthetic validator transition confirmed: operation %s, position %d. Approval and effect evidence remain in the owner account.\n", op.ID, op.Seq)
			return nil
		}
		if os.Args[1] == "architecture-revoke-key" {
			if tenant != "garden.architecture" && !strings.HasPrefix(tenant, "garden.named.") {
				return fmt.Errorf("architecture profile required")
			}
			if err := revokeNamedParticipant(context.Background(), dir, os.Args[2], os.Args[3], os.Args[4], "architecture-participant.json", "architecture-participant-revocation.json", key, time.Now()); err != nil {
				return err
			}
			fmt.Println("Architecture participant key binding and authority revoked; history retained.")
			return nil
		}
		if os.Args[1] == "architecture-enroll-key" || os.Args[1] == "architecture-renew-key" {
			if tenant != "garden.architecture" && !strings.HasPrefix(tenant, "garden.named.") {
				return fmt.Errorf("architecture profile required")
			}
			info, err := os.Lstat(os.Args[5])
			if err != nil || !info.Mode().IsRegular() || info.Size() > 256 {
				return fmt.Errorf("participant public key unavailable")
			}
			data, err := os.ReadFile(os.Args[5])
			if err != nil {
				return fmt.Errorf("participant public key unavailable")
			}
			publicKey, err := pinnedParticipantKey(data, os.Args[6])
			if err != nil {
				return err
			}
			jobs, err := architectureJobScope(os.Args[7])
			if err != nil {
				return err
			}
			scopes := []string{"ledger.plan", "ledger.apply", "ledger.read:product", "ledger.audit-identities:product", "ledger.stage-material:product"}
			stateName, bindingName := "architecture-participant.json", "architecture-binding.json"
			if os.Args[1] == "architecture-renew-key" {
				stateName = "architecture-renewal-" + os.Args[9] + ".json"
				bindingName = "architecture-binding-" + os.Args[9] + ".json"
			}
			grant, name, err := setupScopedKeyParticipant(context.Background(), dir, os.Args[2], os.Args[3], os.Args[4], publicKey, 7, key, time.Now(), stateName, bindingName, scopes, "software:development-participant", "product:garden-architecture", jobs, []string{"F0", "F1"})
			if err != nil {
				return err
			}
			path, err := shareRecoveryBinding(dir, "/Users/Shared", os.Args[8], name, grantMacRead)
			if err != nil {
				return err
			}
			fmt.Println("Participant binding file:", path)
			fmt.Println("Participant authority:", grant)
			return nil
		}
		if os.Args[1] == "source-enroll-key" {
			if err := validateSyntheticTransitionFingerprint(os.Args[4]); err != nil {
				return err
			}
			info, err := os.Lstat(os.Args[5])
			if err != nil || !info.Mode().IsRegular() || info.Size() > 256 {
				return fmt.Errorf("participant public key unavailable")
			}
			data, err := os.ReadFile(os.Args[5])
			if err != nil {
				return fmt.Errorf("participant public key unavailable")
			}
			publicKey, err := pinnedParticipantKey(data, os.Args[6])
			if err != nil {
				return err
			}
			grant, name, err := setupSourceKeyParticipant(context.Background(), dir, os.Args[2], os.Args[3], os.Args[4], publicKey, key, time.Now())
			if err != nil {
				return err
			}
			path, err := shareRecoveryBinding(dir, "/Users/Shared", os.Args[7], name, grantMacRead)
			if err != nil {
				return err
			}
			state, err := loadNamedSeed(dir, "synthetic-validator-transition.json")
			if err != nil {
				return err
			}
			fmt.Println("Synthetic source participant binding file:", path)
			fmt.Println("Synthetic source participant authority:", grant)
			fmt.Println("Synthetic validator transition plan:", state.Plan.ID)
			return nil
		}
		if os.Args[1] == "recovery-revoke-key" {
			if err := revokeRecoveryKeyParticipant(context.Background(), dir, os.Args[2], os.Args[3], os.Args[4], os.Args[5], key, time.Now()); err != nil {
				return err
			}
			fmt.Println("Synthetic recovery participant key binding and authority revoked; history retained.")
			return nil
		}
		if os.Args[1] == "recovery-enroll-key" {
			info, err := os.Lstat(os.Args[6])
			if err != nil || !info.Mode().IsRegular() || info.Size() > 256 {
				return fmt.Errorf("participant public key unavailable")
			}
			data, err := os.ReadFile(os.Args[6])
			if err != nil {
				return fmt.Errorf("participant public key unavailable")
			}
			publicKey, err := pinnedParticipantKey(data, os.Args[7])
			if err != nil {
				return err
			}
			days, err := strconv.Atoi(os.Args[8])
			if err != nil {
				return fmt.Errorf("invalid binding duration")
			}
			grant, name, err := setupRecoveryKeyParticipant(context.Background(), dir, os.Args[2], os.Args[3], os.Args[4], os.Args[5], publicKey, days, key, time.Now())
			if err != nil {
				return err
			}
			path, err := shareRecoveryBinding(dir, "/Users/Shared", os.Args[9], name, grantMacRead)
			if err != nil {
				return err
			}
			fmt.Println("Synthetic participant binding file:", path)
			fmt.Println("Synthetic participant authority:", grant)
			return nil
		}
		if os.Args[1] == "recovery-renew-share" {
			grant, token, err := renewRecoveredAttempt(context.Background(), dir, os.Args[2], os.Args[3], os.Args[4], os.Args[5], os.Args[6], key, time.Now())
			if err != nil {
				return err
			}
			path, err := shareToken(dir, "/Users/Shared", os.Args[7], token, grantMacRead)
			if err != nil {
				return err
			}
			fmt.Println("Renewed synthetic recovery participant credential file:", path)
			fmt.Println("Renewed synthetic recovery participant authority:", grant)
			return nil
		}
		if os.Args[1] == "recovery-retry-share" {
			grant, token, err := recoveryRetryAfterFoundation404(context.Background(), dir, os.Args[2], os.Args[3], os.Args[4], os.Args[5], os.Args[6], key, time.Now())
			if err != nil {
				return err
			}
			path, err := shareToken(dir, "/Users/Shared", os.Args[7], token, grantMacRead)
			if err != nil {
				return err
			}
			fmt.Println("Synthetic recovery participant credential file:", path)
			fmt.Println("Synthetic recovery participant authority:", grant)
			return nil
		}
		if os.Args[1] == "recovery-participant" || os.Args[1] == "recovery-share" {
			grant, token, err := recoveryParticipant(context.Background(), dir, os.Args[2], os.Args[3], os.Args[4], os.Args[5], key, time.Now())
			if err != nil {
				return err
			}
			if os.Args[1] == "recovery-share" {
				path, err := shareToken(dir, "/Users/Shared", os.Args[6], token, grantMacRead)
				if err != nil {
					return err
				}
				fmt.Println("Synthetic recovery participant credential file:", path)
			}
			fmt.Println("Synthetic recovery participant authority:", grant)
			return nil
		}
		if os.Args[1] == "setup" {
			if err := setupOwner(context.Background(), dir, os.Args[2], os.Args[3], os.Args[4], key, time.Now()); err != nil {
				return err
			}
			fmt.Println("Owner authority and credential prepared; token remains in owner account.")
			return nil
		}
		if os.Args[1] == "seed" {
			if err := seedSynthetic(context.Background(), dir, os.Args[2], os.Args[3], os.Args[4], key, time.Now()); err != nil {
				return err
			}
			fmt.Println("Synthetic Product effect confirmed; approval and effect evidence remain in the owner account.")
			return nil
		}
		if os.Args[1] == "participant" {
			grant, err := setupParticipant(context.Background(), dir, os.Args[2], os.Args[3], os.Args[4], key, time.Now())
			if err != nil {
				return err
			}
			fmt.Println("Synthetic software participant authorized with grant:", grant)
			return nil
		}
		if os.Args[1] == "share" {
			grant, err := setupParticipant(context.Background(), dir, os.Args[2], os.Args[3], os.Args[4], key, time.Now())
			if err != nil {
				return err
			}
			state, err := loadNamedSetup(dir, "synthetic-participant-setup.json")
			if err != nil {
				return err
			}
			tokenName := state.TokenFile
			if tokenName == "" {
				tokenName = "synthetic-participant-token"
			}
			path, err := shareToken(dir, "/Users/Shared", os.Args[5], tokenName, grantMacRead)
			if err != nil {
				return err
			}
			fmt.Println("Synthetic participant credential file:", path)
			fmt.Println("Synthetic participant authority:", grant)
			return nil
		}
		if os.Args[1] == "revoke-participant" {
			if err := revokeParticipant(context.Background(), dir, os.Args[2], os.Args[3], os.Args[4], key, time.Now()); err != nil {
				return err
			}
			fmt.Println("Synthetic participant credential and authority revoked; history retained.")
			return nil
		}
		if os.Args[1] == "renew-expired" {
			grant, err := renewExpiredParticipant(context.Background(), dir, os.Args[2], os.Args[3], os.Args[4], key, time.Now())
			if err != nil {
				return err
			}
			fmt.Println("Synthetic participant authority renewed:", grant)
			return nil
		}
		request := adminCallRequest{Service: os.Args[2], CertificateFile: os.Args[3], Endpoint: "/v1/administration/foundation", Tenant: tenant, Issuer: issuer, Audience: audience, Subject: "owner:local", Participant: "person:owner", Payload: json.RawMessage(`{}`)}
		body, err := json.Marshal(request)
		if err != nil {
			return err
		}
		result, err := callAdmin(context.Background(), key, bytes.NewReader(body), time.Now())
		if err != nil {
			return err
		}
		fmt.Println(string(result))
		return nil
	} else if os.Args[1] == "organisation-onboarding-sign" {
		signature, err := signOrganisationOnboarding(dir, os.Stdin, time.Now())
		if err != nil {
			return err
		}
		fmt.Println(signature)
		return nil
	} else if os.Args[1] == "manage" {
		key, err := readKey(dir)
		if err != nil {
			return err
		}
		result, err := callAdmin(context.Background(), key, os.Stdin, time.Now())
		if err != nil {
			return err
		}
		fmt.Println(string(result))
		return nil
	} else if os.Args[1] == "sign" || os.Args[1] == "admin-sign" || os.Args[1] == "architecture-plan-sign" || os.Args[1] == "architecture-import-sign" || os.Args[1] == "organisation-credential-sign" {
		var token string
		var err error
		if os.Args[1] == "organisation-credential-sign" {
			token, err = signOrganisationCredential(dir, os.Stdin, time.Now())
		} else if os.Args[1] == "architecture-plan-sign" {
			token, err = signArchitecturePlanRequest(dir, os.Stdin, time.Now())
		} else if os.Args[1] == "architecture-import-sign" {
			token, err = signArchitectureImportRequest(dir, os.Stdin, time.Now())
		} else {
			token, err = signRequest(dir, os.Stdin, time.Now(), os.Args[1] == "admin-sign")
		}
		if err != nil {
			return err
		}
		nameBytes := make([]byte, 16)
		if _, err = rand.Read(nameBytes); err != nil {
			return err
		}
		path := filepath.Join(dir, "credential-"+hex.EncodeToString(nameBytes))
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		if _, err = file.WriteString(token + "\n"); err != nil {
			file.Close()
			return err
		}
		if err = file.Close(); err != nil {
			return err
		}
		fmt.Println("Credential saved in owner account:", path)
		return nil
	} else if os.Args[1] == "init" {
		public, err = createKey(dir)
	} else {
		public, err = publicKey(dir)
	}
	if err != nil {
		return err
	}
	if os.Args[1] == "public-raw" {
		fmt.Println(public)
	} else {
		fmt.Println("Public issuer key:", public)
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "garden-owner-key:", err)
		os.Exit(1)
	}
}
