package materialblob

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"strings"

	"garden.local/architecture/internal/domain"
)

// AuditHistory verifies every local Material byte reference in authoritative
// operation history, including superseded or retired references. Other URLs
// remain external and are not claimed to be backed up.
func AuditHistory(ctx context.Context, db *sql.DB, root string) (int, error) {
	if db == nil {
		return 0, fmt.Errorf("material history unavailable")
	}
	rows, err := db.QueryContext(ctx, `SELECT changes_json FROM operations ORDER BY seq`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	checked := 0
	for rows.Next() {
		var raw []byte
		var changes []domain.Change
		if err = rows.Scan(&raw); err != nil {
			return 0, err
		}
		if err = json.Unmarshal(raw, &changes); err != nil {
			return 0, err
		}
		for _, c := range changes {
			if c.Kind != domain.ChangeCreateMaterial && c.Kind != domain.ChangeAmendMaterial {
				continue
			}
			ref, _ := c.Payload["content_ref"].(string)
			const prefix = "garden-material://sha256/"
			if !strings.HasPrefix(ref, prefix) {
				continue
			}
			digest := strings.TrimPrefix(ref, prefix)
			hash, ok := c.Payload["hash"].(string)
			if !ok || hash != "sha256:"+digest {
				return 0, fmt.Errorf("local Material hash unavailable")
			}
			data, e := Read(root, digest)
			if e != nil {
				return 0, fmt.Errorf("local Material bytes unavailable or corrupt")
			}
			if value, exists := c.Payload["byte_size"]; exists && value != nil {
				size, ok := value.(float64)
				if !ok || size < 0 || math.Trunc(size) != size || size != float64(len(data)) {
					return 0, fmt.Errorf("local Material size mismatch")
				}
			}
			checked++
		}
	}
	if err = rows.Err(); err != nil {
		return 0, err
	}
	return checked, nil
}
