// garden-recovery-check verifies projections reconstructed from recovered
// synthetic Ledger histories. It has read-only application semantics.
package main

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/user"
	"strconv"
	"time"

	"garden.local/architecture/internal/materialblob"
	"garden.local/architecture/internal/store"
)

func validDSN(raw, schema string) bool {
	return validDSNForDatabase(raw, schema, "garden_local_synthetic")
}
func validDSNForDatabase(raw, schema, database string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "postgres" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.Path != "/"+database || u.User == nil || u.User.Username() != "garden_foundation_writer" {
		return false
	}
	q := u.Query()
	return q.Get("sslmode") == "disable" && q.Get("search_path") == schema
}
func verify(raw, schema string) error {
	return verifyForDatabase(raw, schema, "garden_local_synthetic")
}
func verifyForDatabase(raw, schema, database string) error {
	if !validDSNForDatabase(raw, schema, database) {
		return fmt.Errorf("invalid synthetic recovery database")
	}
	ledger, err := store.NewPostgresStore(raw)
	if err != nil {
		return fmt.Errorf("recovery database unavailable")
	}
	defer ledger.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err = ledger.VerifyProjections(ctx); err != nil {
		return fmt.Errorf("recovered Ledger projection verification failed")
	}
	return nil
}
func verifyMaterials(raw, root string) error {
	return verifyMaterialsForDatabase(raw, root, "garden_local_synthetic")
}
func verifyMaterialsForDatabase(raw, root, database string) error {
	if !validDSNForDatabase(raw, "garden_product", database) {
		return fmt.Errorf("invalid synthetic recovery database")
	}
	ledger, err := store.NewPostgresStore(raw)
	if err != nil {
		return fmt.Errorf("recovery database unavailable")
	}
	defer ledger.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err = materialblob.AuditHistory(ctx, ledger.DB(), root); err != nil {
		return fmt.Errorf("recovered Material verification failed")
	}
	return nil
}
func run() error {
	if len(os.Args) != 1 {
		return fmt.Errorf("unexpected argument")
	}
	u, err := user.Lookup("garden-service")
	if err != nil {
		return fmt.Errorf("service account unavailable")
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil || uid != os.Getuid() || uid != os.Geteuid() {
		return fmt.Errorf("run directly as garden-service")
	}
	database := "garden_local_synthetic"
	switch os.Getenv("GARDEN_LOCAL_PROFILE") {
	case "", "synthetic":
	case "architecture-local":
		database = "garden_architecture_local"
	default:
		return fmt.Errorf("unsupported recovery profile")
	}
	for _, v := range []struct{ name, schema string }{{"GARDEN_RECOVERY_PEOPLE_DSN", "garden_people"}, {"GARDEN_RECOVERY_PRODUCT_DSN", "garden_product"}, {"GARDEN_RECOVERY_DECISION_DSN", "garden_decision"}} {
		if err = verifyForDatabase(os.Getenv(v.name), v.schema, database); err != nil {
			return fmt.Errorf("%s: %w", v.schema, err)
		}
	}
	if root := os.Getenv("GARDEN_RECOVERY_MATERIAL_ROOT"); root != "" {
		if err = verifyMaterialsForDatabase(os.Getenv("GARDEN_RECOVERY_PRODUCT_DSN"), root, database); err != nil {
			return err
		}
		fmt.Println("Recovered local Material history and bytes verified.")
	}
	fmt.Println("Recovered People, Product and Decision projections verified against their histories.")
	return nil
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "garden-recovery-check:", err)
		os.Exit(1)
	}
}
