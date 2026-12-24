// garden-runtime-audit checks that the local Lima runtime resolves its
// templates and guest agents only from the owner-promoted service directory.
// It is a bounded check, not a complete dependency or administrator defence.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"garden.local/architecture/internal/localgarden"
)

type runtimeInfo struct {
	SharePaths   []string `json:"sharePaths"`
	LibexecPaths []string `json:"libexecPaths"`
	GuestAgents  map[string]struct {
		Location string `json:"location"`
	} `json:"guestAgents"`
	VMTypes map[string]struct {
		Location string `json:"location"`
	} `json:"vmTypesEx"`
	Templates []struct {
		Location string `json:"location"`
	} `json:"templates"`
}

func within(root, path string) bool {
	r, e1 := filepath.EvalSymlinks(root)
	p, e2 := filepath.EvalSymlinks(path)
	if e1 != nil || e2 != nil {
		return false
	}
	rel, err := filepath.Rel(r, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && !filepath.IsAbs(rel)
}

func validateRuntime(root string, info runtimeInfo) error {
	if len(info.SharePaths) == 0 || len(info.Templates) == 0 {
		return fmt.Errorf("runtime resources unavailable")
	}
	for _, p := range append(append([]string{}, info.SharePaths...), info.LibexecPaths...) {
		if !within(root, p) {
			return fmt.Errorf("runtime resolves resources outside the protected directory")
		}
	}
	for _, v := range info.Templates {
		if !within(root, v.Location) {
			return fmt.Errorf("runtime template outside the protected directory")
		}
	}
	arch := "aarch64"
	if runtime.GOARCH == "amd64" {
		arch = "x86_64"
	}
	agent, ok := info.GuestAgents[arch]
	if !ok || !within(root, agent.Location) {
		return fmt.Errorf("runtime guest agent unavailable or outside the protected directory")
	}
	if driver, ok := info.VMTypes["vz"]; !ok || driver.Location != "internal" {
		return fmt.Errorf("protected native VM driver unavailable")
	}
	return nil
}

func allowedRuntimePath(home, root string) bool {
	names := []string{".garden-operational-synthetic", ".garden-operational-architecture"}
	relative, err := filepath.Rel(home, root)
	if err == nil {
		parts := strings.Split(relative, string(os.PathSeparator))
		if len(parts) > 0 {
			if suffix, ok := strings.CutPrefix(parts[0], ".garden-service-named-"); ok {
				if profile, e := localgarden.Named(suffix); e == nil && parts[0] == profile.ServiceDirectory {
					names = append(names, profile.ServiceDirectory)
				}
			}
		}
	}
	for _, name := range names {
		stateRoot := filepath.Join(home, name)
		if root == filepath.Join(stateRoot, "runtime") {
			return true
		}
		rel, err := filepath.Rel(filepath.Join(stateRoot, "releases"), root)
		parts := strings.Split(rel, string(os.PathSeparator))
		if err == nil && len(parts) == 2 && regexp.MustCompile(`^next-[0-9a-f]{24}$`).MatchString(parts[0]) && parts[1] == "runtime" {
			return true
		}
	}
	return false
}

func run() error {
	if len(os.Args) != 2 {
		return fmt.Errorf("expected runtime directory")
	}
	u, err := user.Lookup("garden-service")
	if err != nil {
		return fmt.Errorf("service account unavailable")
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil || os.Getuid() != uid || os.Geteuid() != uid {
		return fmt.Errorf("run directly as garden-service")
	}
	root := os.Args[1]
	if !allowedRuntimePath(u.HomeDir, root) {
		return fmt.Errorf("unexpected runtime directory")
	}
	cmd := exec.Command(filepath.Join(root, "bin", "limactl"), "info")
	cmd.Env = []string{"HOME=" + u.HomeDir, "USER=garden-service", "LOGNAME=garden-service", "PATH=" + filepath.Join(root, "bin") + ":/usr/bin:/bin:/usr/sbin:/sbin"}
	output, err := cmd.Output()
	if err != nil || len(output) > 4<<20 {
		return fmt.Errorf("runtime inspection unavailable")
	}
	var info runtimeInfo
	if json.Unmarshal(output, &info) != nil {
		return fmt.Errorf("invalid runtime inspection")
	}
	if err = validateRuntime(root, info); err != nil {
		return err
	}
	fmt.Println("Protected runtime resource paths verified; administrator and process trust remain required.")
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "garden-runtime-audit:", err)
		os.Exit(1)
	}
}
