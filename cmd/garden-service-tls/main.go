// garden-service-tls prepares a local TLS identity under the service account.
// It does not provision a Garden, distribute trust, or authorize deployment.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"garden.local/architecture/internal/localgarden"
)

func createTLS(dir string, now time.Time) (string, error) {
	if err := os.Mkdir(dir, 0700); err != nil {
		return "", fmt.Errorf("service TLS directory exists or cannot be created; existing data retained: %w", err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", err
	}
	cert := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "garden-local-service"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(365 * 24 * time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, public, private)
	if err != nil {
		return "", err
	}
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return "", err
	}
	write := func(name, kind string, data []byte) error {
		f, e := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return e
		}
		if e = pem.Encode(f, &pem.Block{Type: kind, Bytes: data}); e != nil {
			f.Close()
			return e
		}
		if e = f.Sync(); e != nil {
			f.Close()
			return e
		}
		return f.Close()
	}
	if err = write("service.key", "PRIVATE KEY", key); err != nil {
		return "", err
	}
	if err = write("service.crt", "CERTIFICATE", der); err != nil {
		return "", err
	}
	digest := sha256.Sum256(der)
	return fmt.Sprintf("%x", digest), nil
}

func run() error {
	if !(len(os.Args) == 2 && (os.Args[1] == "init" || os.Args[1] == "architecture-init")) && !(len(os.Args) == 3 && ((os.Args[1] == "recovery-init" && regexp.MustCompile(`^recovery-[0-9a-f]{24}$`).MatchString(os.Args[2])) || os.Args[1] == "named-init")) {
		return fmt.Errorf("expected init, architecture-init, named-init <name> or recovery-init <recovery-id>")
	}
	u, err := user.Lookup("garden-service")
	if err != nil {
		return fmt.Errorf("service account unavailable")
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil || os.Geteuid() != uid || os.Getuid() != uid || !filepath.IsAbs(u.HomeDir) {
		return fmt.Errorf("run directly as garden-service")
	}
	dir := filepath.Join(u.HomeDir, ".garden-service-tls")
	if os.Args[1] == "architecture-init" {
		dir = filepath.Join(u.HomeDir, ".garden-architecture-service-tls")
	}
	if os.Args[1] == "named-init" {
		profile, e := localgarden.Named(os.Args[2])
		if e != nil {
			return e
		}
		dir = filepath.Join(u.HomeDir, profile.TLSDirectory)
	}
	if os.Args[1] == "recovery-init" {
		root := filepath.Join(u.HomeDir, ".garden-operational-synthetic", os.Args[2])
		info, err := os.Lstat(root)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
			return fmt.Errorf("recovery state unavailable")
		}
		for _, name := range []string{"target-container", "comparison.txt"} {
			info, err = os.Lstat(filepath.Join(root, name))
			if err != nil || !info.Mode().IsRegular() {
				return fmt.Errorf("verified recovery state unavailable")
			}
		}
		dir = filepath.Join(root, "service-tls")
	}
	fingerprint, err := createTLS(dir, time.Now())
	if err != nil {
		return err
	}
	fmt.Println("Service certificate SHA-256:", fingerprint)
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "garden-service-tls:", err)
		os.Exit(1)
	}
}
