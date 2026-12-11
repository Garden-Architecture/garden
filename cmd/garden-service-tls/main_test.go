package main

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestServiceTLSIdentityIsLocalAndNotOverwritten(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	if _, err := createTLS(dir, time.Now()); err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "service.crt"), filepath.Join(dir, "service.key"))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if err = cert.VerifyHostname("127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if err = cert.VerifyHostname("example.com"); err == nil {
		t.Fatal("certificate accepted non-local hostname")
	}
	info, err := os.Stat(filepath.Join(dir, "service.key"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("private key permissions")
	}
	if _, err = createTLS(dir, time.Now()); err == nil {
		t.Fatal("existing identity overwritten")
	}
}
