package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestAllowedRuntimePath(t *testing.T) {
	home := "/Users/garden-service"
	for _, profile := range []string{".garden-operational-synthetic", ".garden-operational-architecture", ".garden-service-named-candidate"} {
		base := filepath.Join(home, profile)
		for _, path := range []string{filepath.Join(base, "runtime"), filepath.Join(base, "releases", "next-"+strings.Repeat("a", 24), "runtime")} {
			if !allowedRuntimePath(home, path) {
				t.Fatalf("valid path rejected: %s", path)
			}
		}
	}
	for _, path := range []string{filepath.Join(home, ".garden-operational-other", "runtime"), filepath.Join(home, ".garden-service-named-INVALID", "runtime"), filepath.Join(home, ".garden-service-named-candidate", "extra", "runtime"), filepath.Join(home, ".garden-operational-architecture", "releases", "next-bad", "runtime"), filepath.Join(home, "runtime")} {
		if allowedRuntimePath(home, path) {
			t.Fatalf("invalid path accepted: %s", path)
		}
	}
}

func TestRuntimeAuditRejectsExternalResources(t *testing.T) {
	root := t.TempDir()
	share := filepath.Join(root, "share")
	if err := os.Mkdir(share, 0700); err != nil {
		t.Fatal(err)
	}
	agent := filepath.Join(share, "agent")
	template := filepath.Join(share, "template")
	for _, p := range []string{agent, template} {
		if err := os.WriteFile(p, []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	arch := "aarch64"
	if runtime.GOARCH == "amd64" {
		arch = "x86_64"
	}
	info := runtimeInfo{SharePaths: []string{share}, GuestAgents: map[string]struct {
		Location string `json:"location"`
	}{arch: {Location: agent}}, VMTypes: map[string]struct {
		Location string `json:"location"`
	}{"vz": {Location: "internal"}}, Templates: []struct {
		Location string `json:"location"`
	}{{Location: template}}}
	if err := validateRuntime(root, info); err != nil {
		t.Fatal(err)
	}
	info.SharePaths = append(info.SharePaths, os.TempDir())
	if err := validateRuntime(root, info); err == nil {
		t.Fatal("external runtime resource accepted")
	}
	link := filepath.Join(root, "outside")
	if err := os.Symlink(os.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	info.SharePaths = []string{link}
	if err := validateRuntime(root, info); err == nil {
		t.Fatal("runtime symlink escape accepted")
	}
}

func TestRelocatedInstalledLimaResources(t *testing.T) {
	root := os.Getenv("GARDEN_TEST_RUNTIME_ROOT")
	if root == "" {
		t.Skip("relocated installed-runtime fixture not configured")
	}
	cmd := exec.Command(filepath.Join(root, "bin", "limactl"), "info")
	cmd.Env = []string{"HOME=" + os.Getenv("HOME"), "USER=" + os.Getenv("USER"), "PATH=" + filepath.Join(root, "bin") + ":/usr/bin:/bin:/usr/sbin:/sbin"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var info runtimeInfo
	if err = json.Unmarshal(out, &info); err != nil {
		t.Fatal(err)
	}
	if err = validateRuntime(root, info); err != nil {
		t.Fatal(err)
	}
}
