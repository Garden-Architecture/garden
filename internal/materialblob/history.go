package materialblob

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"

	"garden.local/architecture/internal/domain"
)

// HistorySummary reports availability without exposing Material names, hashes,
// or bytes. It is diagnostic only and does not declare a backup complete.
type HistorySummary struct {
	LocalReferences int  `json:"local_references"`
	Available       int  `json:"available"`
	Missing         int  `json:"missing"`
	InvalidMetadata int  `json:"invalid_metadata"`
	UnsafeOrCorrupt int  `json:"unsafe_or_corrupt"`
	SizeMismatch    int  `json:"size_mismatch"`
	RootUnavailable bool `json:"root_unavailable"`
}

func InspectHistory(ctx context.Context, db *sql.DB, root string) (HistorySummary, error) {
	var result HistorySummary
	if db == nil {
		return result, fmt.Errorf("material history unavailable")
	}
	result.RootUnavailable = checkRoot(root) != nil
	rows, err := db.QueryContext(ctx, `SELECT changes_json FROM operations ORDER BY seq`)
	if err != nil {
		return result, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		var changes []domain.Change
		if err = rows.Scan(&raw); err != nil {
			return result, err
		}
		if err = json.Unmarshal(raw, &changes); err != nil {
			return result, err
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
			result.LocalReferences++
			digest := strings.TrimPrefix(ref, prefix)
			hash, ok := c.Payload["hash"].(string)
			if !ok || !digestPattern.MatchString(digest) || hash != "sha256:"+digest {
				result.InvalidMetadata++
				continue
			}
			if result.RootUnavailable {
				continue
			}
			if _, e := os.Lstat(filepath.Join(root, digest)); os.IsNotExist(e) {
				result.Missing++
				continue
			}
			data, e := Read(root, digest)
			if e != nil {
				result.UnsafeOrCorrupt++
				continue
			}
			if value, exists := c.Payload["byte_size"]; exists && value != nil {
				size, ok := value.(float64)
				if !ok || size < 0 || math.Trunc(size) != size || size != float64(len(data)) {
					result.SizeMismatch++
					continue
				}
			}
			result.Available++
		}
	}
	if err = rows.Err(); err != nil {
		return result, err
	}
	return result, nil
}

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
