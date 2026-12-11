package kernel_test

import (
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// These are generic Kernel collaborators, not a list of Product domain
// packages. New repository-local dependencies require an explicit review.
var kernelLocalImports = map[string]bool{
	"garden.local/architecture/internal/domain":  true,
	"garden.local/architecture/internal/planner": true,
	"garden.local/architecture/internal/policy":  true,
	"garden.local/architecture/internal/store":   true,
}

func checkKernelImports(name string, src io.Reader) error {
	file, err := parser.ParseFile(token.NewFileSet(), name, src, parser.ImportsOnly)
	if err != nil {
		return fmt.Errorf("parse %s: %w", name, err)
	}
	for _, spec := range file.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return fmt.Errorf("invalid import in %s: %w", name, err)
		}
		if (path == "garden.local/architecture" || strings.HasPrefix(path, "garden.local/architecture/")) && !kernelLocalImports[path] {
			return fmt.Errorf("Kernel file %s imports unreviewed local package %s", name, path)
		}
	}
	return nil
}

func TestKernelProductionImportsStayWithinBoundary(t *testing.T) {
	// Go runs package tests with the package source directory as cwd. Unlike
	// runtime.Caller paths, this remains usable when builds enable -trimpath.
	root, err := os.Getwd()
	if err != nil {
		t.Fatalf("cannot locate Kernel source: %v", err)
	}
	files := 0
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if path != root && (entry.Name() == "testdata" || entry.Name() == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("Kernel source is a symlink: %s", path)
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		files++
		return checkKernelImports(path, f)
	})
	if err != nil {
		t.Fatal(err)
	}
	if files == 0 {
		t.Fatal("no Kernel production files inspected")
	}
}

func TestKernelImportBoundaryRejectsDomainImports(t *testing.T) {
	cases := []struct {
		name, source string
		wantError    bool
	}{
		{"generic collaborators", "package kernel\nimport (\"context\"; \"garden.local/architecture/internal/domain\"; \"garden.local/architecture/internal/store\")", false},
		{"product alias", "package kernel\nimport product \"garden.local/architecture/internal/productledger\"", true},
		{"people and decision domain", "package kernel\nimport _ \"garden.local/architecture/internal/governance\"", true},
		{"product subpackage", "package kernel\nimport . \"garden.local/architecture/internal/productledger/example\"", true},
		{"unreviewed local package", "package kernel\nimport \"garden.local/architecture/internal/newdomain\"", true},
		{"malformed source", "package kernel\nimport (", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := checkKernelImports(tc.name, strings.NewReader(tc.source))
			if (err != nil) != tc.wantError {
				t.Fatalf("checkKernelImports() error = %v, want error %v", err, tc.wantError)
			}
		})
	}
}
