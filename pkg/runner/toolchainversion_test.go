package runner

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/unidoc/unisupply/internal/netlog"
	"github.com/unidoc/unisupply/pkg/offline"
)

// goShim puts a `go` on PATH that prints its GOPROXY as the release, so a test sees the environment
// scanToolchainVersion ran the go command with.
func goShim(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the go shim is a shell script")
	}
	dir := t.TempDir()
	script := "#!/bin/sh\necho \"proxy=$GOPROXY\"\n"
	if err := os.WriteFile(filepath.Join(dir, "go"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("GOPROXY", "https://proxy.example")
}

// scanToolchainVersion's go env can download the toolchain go.mod names, so it is a NET SUBPROCESS line naming
// GOTOOLCHAIN. Not parallel: netlog is a process-wide sink.
func TestScanToolchainVersion_NetworkLog(t *testing.T) {
	goShim(t)
	var buf bytes.Buffer
	netlog.Enable(&buf)
	t.Cleanup(netlog.Disable)

	if got := scanToolchainVersion(t.Context(), t.TempDir()); got != "proxy=https://proxy.example" {
		t.Errorf("scanToolchainVersion = %q, want the shim's output with the inherited GOPROXY", got)
	}
	line := strings.TrimSpace(buf.String())
	if !strings.HasPrefix(line, "NET SUBPROCESS go env GOVERSION") || !strings.Contains(line, "GOTOOLCHAIN") ||
		strings.Contains(line, "\n") {
		t.Errorf("network log = %q, want one NET SUBPROCESS go env GOVERSION line naming GOTOOLCHAIN", buf.String())
	}
}

// Offline, the go env runs with offline.Env (GOPROXY=off), so it cannot fetch a toolchain, and the log line says so.
func TestScanToolchainVersion_OfflineEnv(t *testing.T) {
	goShim(t)
	offline.Enable()
	t.Cleanup(offline.Disable)
	var buf bytes.Buffer
	netlog.Enable(&buf)
	t.Cleanup(netlog.Disable)

	if got := scanToolchainVersion(t.Context(), t.TempDir()); got != "proxy=off" {
		t.Errorf("scanToolchainVersion offline = %q, want the go command run with GOPROXY=off", got)
	}
	if line := buf.String(); !strings.Contains(line, "GOPROXY=off") {
		t.Errorf("network log offline = %q, want the offline note", line)
	}
}
