// garden-foundation exposes a bounded local founding operation only to an
// authenticated founder over loopback TLS. It never runs migrations itself.
package main

import (
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"strconv"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/foundation"
	"garden.local/architecture/internal/store"
)

func safeDSN(raw, schema string) bool {
	return safeProfileDSN(raw, schema, "garden_local_synthetic")
}

func safeProfileDSN(raw, schema, database string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "postgres" || u.Hostname() != "127.0.0.1" || u.Path != "/"+database || u.User == nil || u.User.Username() != "garden_foundation_writer" {
		return false
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return false
	}
	for name, values := range q {
		if (name != "search_path" && name != "sslmode") || len(values) != 1 {
			return false
		}
	}
	return q.Get("search_path") == schema && (q.Get("sslmode") == "" || q.Get("sslmode") == "disable" || q.Get("sslmode") == "verify-full")
}

// Profiles have fixed database and tenant identities. In particular, a caller
// cannot redirect the founding credential to another database by changing a URL.
func foundationProfile(profile string) (database, tenant string, err error) {
	switch profile {
	case "", "synthetic":
		return "garden_local_synthetic", "garden.synthetic", nil
	case "architecture-local":
		return "garden_architecture_local", "garden.architecture", nil
	default:
		return "", "", fmt.Errorf("unsupported foundation profile")
	}
}

func run() error {
	u, err := user.Lookup("garden-service")
	if err != nil {
		return fmt.Errorf("service account unavailable")
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil || os.Getuid() != uid || os.Geteuid() != uid {
		return fmt.Errorf("run directly as garden-service")
	}
	database, tenant, err := foundationProfile(os.Getenv("GARDEN_FOUNDATION_PROFILE"))
	if err != nil {
		return err
	}
	peopleDSN, productDSN := os.Getenv("GARDEN_FOUNDATION_PEOPLE_DSN"), os.Getenv("GARDEN_FOUNDATION_PRODUCT_DSN")
	if !safeProfileDSN(peopleDSN, "garden_people", database) || !safeProfileDSN(productDSN, "garden_product", database) {
		return fmt.Errorf("foundation database does not match the selected local profile")
	}
	public, err := base64.StdEncoding.DecodeString(os.Getenv("GARDEN_AUTH_ED25519_PUBLIC_BASE64"))
	if err != nil || len(public) != ed25519.PublicKeySize {
		return fmt.Errorf("founder public key unavailable")
	}
	issuer, audience := os.Getenv("GARDEN_ISSUER"), os.Getenv("GARDEN_AUDIENCE")
	if issuer == "" || audience == "" {
		return fmt.Errorf("issuer and audience required")
	}
	cert, err := tls.LoadX509KeyPair(os.Getenv("GARDEN_TLS_CERT_FILE"), os.Getenv("GARDEN_TLS_KEY_FILE"))
	if err != nil {
		return fmt.Errorf("service TLS identity unavailable")
	}
	people, err := store.NewPostgresStore(peopleDSN)
	if err != nil {
		return fmt.Errorf("People Ledger unavailable")
	}
	defer people.Close()
	product, err := store.NewPostgresStore(productDSN)
	if err != nil {
		return fmt.Errorf("Product Ledger unavailable")
	}
	defer product.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	listener = tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	handler := &foundation.Handler{Verifier: auth.Verifier{PublicKey: public, Issuer: issuer, Audience: audience, Now: time.Now}, People: people, Product: product, Tenant: tenant, Owner: "person:owner", ManagerID: "grant:owner-manager", Now: time.Now}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	if tenant == "garden.synthetic" {
		fmt.Println("Synthetic foundation listening:", listener.Addr().String())
	} else {
		fmt.Println("Architecture foundation listening:", listener.Addr().String())
	}
	return server.Serve(listener)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "garden-foundation:", err)
		os.Exit(1)
	}
}
