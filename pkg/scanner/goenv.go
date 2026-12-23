package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/unidoc/unisupply/internal/netlog"
)

// goVersionEnvPrefix is the environment entry govulncheck reads to override the
// Go version it matches standard-library vulnerabilities against.
const goVersionEnvPrefix = "GOVERSION="

// goEnv is what the go command resolves for a directory.
type goEnv struct {
	version  string // GOVERSION
	root     string // GOROOT
	cgo      string // CGO_ENABLED, "0" or "1"
	modCache string // GOMODCACHE; may be empty
	goos     string // GOOS
	goarch   string // GOARCH
}

// resolveGoEnv returns the Go version, GOROOT, CGO_ENABLED, GOMODCACHE, GOOS and GOARCH that the go command resolves
// when run in dir. An empty dir uses the process working directory, which is
// where govulncheck resolves its own values, so comparing the two results
// shows whether the project and the scanner use different toolchains.
// CGO_ENABLED, GOOS and GOARCH are read from go env, not the process environment, so the defaults the go command
// applies (cgo off without a C compiler, the toolchain's own platform) and a `go env -w` setting count.
//
// It is logged as a NET SUBPROCESS line, like the other go commands: in a module whose go.mod names a toolchain that is
// not installed, go env downloads it (GOTOOLCHAIN), and with --direct-only and no dependencies this is the first go
// command run in the project. It is not run offline (the vulnerability scan is skipped there), so the note does not
// describe offline settings.
func resolveGoEnv(ctx context.Context, dir string) (goEnv, error) {
	where := "in the project"
	if dir == "" {
		where = "in unisupply's working directory"
	}
	netlog.Subprocess("go env -json GOVERSION GOROOT CGO_ENABLED GOMODCACHE GOOS GOARCH",
		"reads the Go toolchain and platform "+where+"; may download the Go toolchain a go.mod there names, see GOTOOLCHAIN")

	cmd := exec.CommandContext(ctx, "go", "env", "-json", "GOVERSION", "GOROOT", "CGO_ENABLED", "GOMODCACHE", "GOOS", "GOARCH")
	cmd.Dir = dir

	out, err := cmd.Output()
	if err != nil {
		return goEnv{}, fmt.Errorf("go env: %w", err)
	}

	var env struct {
		GoVersion  string `json:"GOVERSION"`
		GoRoot     string `json:"GOROOT"`
		CgoEnabled string `json:"CGO_ENABLED"`
		ModCache   string `json:"GOMODCACHE"`
		GoOS       string `json:"GOOS"`
		GoArch     string `json:"GOARCH"`
	}
	if err := json.Unmarshal(out, &env); err != nil {
		return goEnv{}, fmt.Errorf("decoding go env output: %w", err)
	}
	if env.GoVersion == "" || env.GoRoot == "" {
		return goEnv{}, fmt.Errorf("go env returned an empty GOVERSION (%q) or GOROOT (%q)", env.GoVersion, env.GoRoot)
	}
	return goEnv{
		version: env.GoVersion, root: env.GoRoot, cgo: env.CgoEnabled, modCache: env.ModCache,
		goos: env.GoOS, goarch: env.GoArch,
	}, nil
}

// govulncheckEnv returns the environment for the govulncheck run, in either mode
// (in the child process it is the child's environment, plus the marker):
// a copy of base with GOVERSION set to goVersion. govulncheck reads GOVERSION
// from this environment before it would exec `go env` in the process working
// directory, so setting it makes standard-library matching follow the project's
// toolchain. base is returned unchanged (as a copy) when goVersion is empty or
// when base already sets GOVERSION to a value: an explicit setting by the user
// wins, and govulncheck takes the last match, so appending would silently
// override it. The go command ignores GOVERSION in its environment, so such a
// value is usually a leftover; when it differs from goVersion it is returned as
// the second result so the caller can say so. An empty GOVERSION= counts as
// unset: govulncheck would run `go env` in the wrong directory for it, so those
// entries are dropped and goVersion is appended.
func govulncheckEnv(base []string, goVersion string) (env []string, inherited string) {
	env = make([]string, len(base), len(base)+1)
	copy(env, base)

	if goVersion == "" {
		return env, ""
	}
	// govulncheck takes the last GOVERSION= entry.
	last := ""
	for _, e := range base {
		if v, ok := strings.CutPrefix(e, goVersionEnvPrefix); ok {
			last = v
		}
	}
	if last != "" {
		if last != goVersion {
			return env, last
		}
		return env, ""
	}
	env = slices.DeleteFunc(env, func(e string) bool { return strings.HasPrefix(e, goVersionEnvPrefix) })
	return append(env, goVersionEnvPrefix+goVersion), ""
}

// rebaseStdlibFile re-expresses a standard-library frame filename relative to
// the project's GOROOT. govulncheck makes stdlib filenames relative to the
// GOROOT of the process it runs in (scannerGOROOT), while the package sources
// come from the project's toolchain (projectGOROOT); when the two differ the
// filename climbs out with "../". The result is a path inside the project's
// GOROOT such as "src/sync/once.go". filename is returned unchanged when it is
// empty, either root is empty, the roots are the same, or the rebased path
// would still leave the project's GOROOT, so that the caller's drop rule
// applies to it.
func rebaseStdlibFile(filename, scannerGOROOT, projectGOROOT string) string {
	if filename == "" || scannerGOROOT == "" || projectGOROOT == "" {
		return filename
	}
	if filepath.Clean(scannerGOROOT) == filepath.Clean(projectGOROOT) {
		return filename
	}

	abs := filepath.Join(scannerGOROOT, filepath.FromSlash(filename))
	rel, err := filepath.Rel(projectGOROOT, abs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return filename
	}
	return filepath.ToSlash(rel)
}
