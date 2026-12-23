package scanner

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/unidoc/unisupply/internal/netlog"
)

func TestGovulncheckEnv(t *testing.T) {
	tests := []struct {
		name          string
		base          []string
		version       string
		want          []string
		wantInherited string // the inherited GOVERSION that differs from version
	}{
		{"appends", []string{"A=1", "B=2"}, "go1.25.0", []string{"A=1", "B=2", "GOVERSION=go1.25.0"}, ""},
		{"empty base", nil, "go1.25.0", []string{"GOVERSION=go1.25.0"}, ""},
		{"empty version", []string{"A=1"}, "", []string{"A=1"}, ""},
		{"empty version keeps an inherited value", []string{"GOVERSION=go1.20.0"}, "", []string{"GOVERSION=go1.20.0"}, ""},
		{"existing GOVERSION wins and is reported", []string{"A=1", "GOVERSION=go1.20.0"}, "go1.25.0", []string{"A=1", "GOVERSION=go1.20.0"}, "go1.20.0"},
		{"existing GOVERSION equal to the project's", []string{"A=1", "GOVERSION=go1.25.0"}, "go1.25.0", []string{"A=1", "GOVERSION=go1.25.0"}, ""},
		{"empty GOVERSION counts as unset", []string{"A=1", "GOVERSION=", "B=2"}, "go1.25.0", []string{"A=1", "B=2", "GOVERSION=go1.25.0"}, ""},
		{"the last GOVERSION entry decides: empty last", []string{"GOVERSION=go1.20.0", "GOVERSION="}, "go1.25.0", []string{"GOVERSION=go1.25.0"}, ""},
		{"the last GOVERSION entry decides: value last", []string{"GOVERSION=", "GOVERSION=go1.20.0"}, "go1.25.0", []string{"GOVERSION=", "GOVERSION=go1.20.0"}, "go1.20.0"},
		{"similar prefix is not GOVERSION", []string{"GOVERSIONX=1"}, "go1.25.0", []string{"GOVERSIONX=1", "GOVERSION=go1.25.0"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, inherited := govulncheckEnv(tt.base, tt.version)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("govulncheckEnv() = %v, want %v", got, tt.want)
			}
			if inherited != tt.wantInherited {
				t.Errorf("govulncheckEnv() inherited = %q, want %q", inherited, tt.wantInherited)
			}
		})
	}
}

func TestGovulncheckEnv_DoesNotAliasBase(t *testing.T) {
	// Spare capacity would let an in-place append write into the caller's array.
	backing := make([]string, 1, 4)
	backing[0] = "A=1"
	base := backing[:1]

	got, _ := govulncheckEnv(base, "go1.25.0")
	if len(base) != 1 || base[0] != "A=1" {
		t.Errorf("base mutated: %v", base)
	}
	if spare := backing[:2][1]; spare != "" {
		t.Errorf("append wrote into base's backing array: %q", spare)
	}
	got[0] = "CHANGED=1"
	if base[0] != "A=1" {
		t.Errorf("result shares memory with base: %v", base)
	}

	unchanged, _ := govulncheckEnv(base, "")
	unchanged[0] = "CHANGED=1"
	if base[0] != "A=1" {
		t.Errorf("unchanged copy shares memory with base: %v", base)
	}
}

func TestRebaseStdlibFile(t *testing.T) {
	root := t.TempDir()
	scanner := filepath.Join(root, "toolchain@go1.26.8")
	project := filepath.Join(root, "toolchain@go1.25.0")
	crossFile := "../toolchain@go1.25.0/src/sync/once.go"

	tests := []struct {
		name                      string
		filename, scannerR, projR string
		want                      string
	}{
		{"equal roots", "src/sync/once.go", scanner, scanner, "src/sync/once.go"},
		{"equal roots after clean", "src/sync/once.go", scanner, scanner + string(filepath.Separator), "src/sync/once.go"},
		{"differing roots", crossFile, scanner, project, "src/sync/once.go"},
		{"empty filename", "", scanner, project, ""},
		{"empty scanner root", crossFile, "", project, crossFile},
		{"empty project root", crossFile, scanner, "", crossFile},
		{"result leaves project root", "../../elsewhere/x.go", scanner, project, "../../elsewhere/x.go"},
		{"result is the parent of project root", "..", scanner, project, ".."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := rebaseStdlibFile(tt.filename, tt.scannerR, tt.projR); got != tt.want {
				t.Errorf("rebaseStdlibFile(%q) = %q, want %q", tt.filename, got, tt.want)
			}
		})
	}
}

func TestParseGovulncheckJSONWithOptions_RebasesStdlibFrames(t *testing.T) {
	root := t.TempDir()
	opts := gvcParseOptions{
		scannerGOROOT: filepath.Join(root, "toolchain@go1.26.8"),
		projectGOROOT: filepath.Join(root, "toolchain@go1.25.0"),
	}

	stream := `{"osv":{"id":"GO-STD-1","summary":"sync issue"}}` + "\n" +
		`{"SBOM":{"roots":["example.com/app"]}}` + "\n" +
		gvcTestFinding("GO-STD-1",
			gvcTestFrame("stdlib", "v1.25.0", "sync", "Do", "*Once", "../toolchain@go1.25.0/src/sync/once.go", 52, 3),
			gvcTestFrame("example.com/app", "", "example.com/app", "main", "", "../cgo/gen.go", 7, 2),
		)

	parse := func(t *testing.T, withOpts bool) Vulnerability {
		t.Helper()
		buf := bytes.NewBufferString(stream)
		var res map[string][]Vulnerability
		var err error
		if withOpts {
			res, err = parseGovulncheckJSONWithOptions(buf, opts)
		} else {
			res, err = parseGovulncheckJSON(buf)
		}
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if len(res["stdlib"]) != 1 {
			t.Fatalf("stdlib vulnerabilities = %d, want 1", len(res["stdlib"]))
		}
		return res["stdlib"][0]
	}

	// frameFor returns the frame whose name ends in suffix.
	frameFor := func(t *testing.T, v Vulnerability, suffix string) CallFrame {
		t.Helper()
		for _, f := range v.CallTrace {
			if strings.HasSuffix(f.Name, suffix) {
				return f
			}
		}
		t.Fatalf("no frame ending in %q in %+v", suffix, v.CallTrace)
		return CallFrame{}
	}

	t.Run("with options", func(t *testing.T) {
		v := parse(t, true)
		std := frameFor(t, v, "Once.Do")
		if std.File != "src/sync/once.go" || std.Line != 52 || std.Column != 3 {
			t.Errorf("stdlib frame = %+v, want File src/sync/once.go line 52 col 3", std)
		}
		app := frameFor(t, v, "main")
		if app.File != "" || app.Line != 7 {
			t.Errorf("non-stdlib frame = %+v, want File dropped and Line kept", app)
		}
	})

	t.Run("without options", func(t *testing.T) {
		v := parse(t, false)
		if std := frameFor(t, v, "Once.Do"); std.File != "" || std.Line != 52 {
			t.Errorf("stdlib frame = %+v, want File dropped and Line kept", std)
		}
	})
}

func TestResolveGoEnv(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go is not on PATH")
	}

	env, err := resolveGoEnv(context.Background(), t.TempDir())
	if err != nil {
		t.Fatalf("resolveGoEnv: %v", err)
	}
	if !strings.HasPrefix(env.version, "go") {
		t.Errorf("version = %q, want a go-prefixed version", env.version)
	}
	if !filepath.IsAbs(env.root) {
		t.Errorf("goRoot = %q, want an absolute path", env.root)
	}
	if !filepath.IsAbs(env.modCache) {
		t.Errorf("modCache = %q, want an absolute path", env.modCache)
	}
}

// CGO_ENABLED comes from go env, so the setting of the scan's environment shows in it.
func TestResolveGoEnv_CgoEnabled(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go is not on PATH")
	}
	for _, want := range []string{"0", "1"} {
		t.Setenv("CGO_ENABLED", want)
		env, err := resolveGoEnv(context.Background(), t.TempDir())
		if err != nil {
			t.Fatalf("resolveGoEnv: %v", err)
		}
		if env.cgo != want {
			t.Errorf("CGO_ENABLED=%s: cgoEnabled = %q", want, env.cgo)
		}
	}
}

// GOOS and GOARCH come from go env, so a `go env -w` setting (the GOENV file) counts when the environment sets neither.
func TestResolveGoEnv_Platform(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go is not on PATH")
	}
	t.Setenv("GOTOOLCHAIN", "local")
	t.Setenv("GOOS", "")
	t.Setenv("GOARCH", "")
	goenv := filepath.Join(t.TempDir(), "goenv")
	if err := os.WriteFile(goenv, []byte("GOOS=plan9\nGOARCH=amd64\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOENV", goenv)
	env, err := resolveGoEnv(context.Background(), t.TempDir())
	if err != nil {
		t.Fatalf("resolveGoEnv: %v", err)
	}
	if env.goos != "plan9" || env.goarch != "amd64" {
		t.Errorf("goos/goarch = %q/%q, want plan9/amd64 from the GOENV file", env.goos, env.goarch)
	}
	if got := scanPlatform(env, true); got != "plan9/amd64" {
		t.Errorf("scanPlatform = %q, want plan9/amd64", got)
	}
}

// GOMODCACHE comes from go env too, so a cache that the scan's environment moves shows in it.
func TestResolveGoEnv_ModCache(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go is not on PATH")
	}
	cache := t.TempDir()
	t.Setenv("GOMODCACHE", cache)
	env, err := resolveGoEnv(context.Background(), t.TempDir())
	if err != nil {
		t.Fatalf("resolveGoEnv: %v", err)
	}
	if env.modCache != cache {
		t.Errorf("modCache = %q, want %q", env.modCache, cache)
	}
}

func TestResolveGoEnv_EmptyDirUsesProcessDirectory(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go is not on PATH")
	}

	env, err := resolveGoEnv(context.Background(), "")
	if err != nil {
		t.Fatalf("resolveGoEnv: %v", err)
	}
	if env.version == "" || env.root == "" {
		t.Errorf("got empty values: %q, %q", env.version, env.root)
	}
}

// TestResolveGoEnv_NetworkLog checks that both go env calls show in --network-log as a NET SUBPROCESS line saying
// where they run, since either can download a toolchain. Not parallel: netlog is a process-wide sink.
func TestResolveGoEnv_NetworkLog(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go is not on PATH")
	}
	var buf bytes.Buffer
	netlog.Enable(&buf)
	t.Cleanup(netlog.Disable)

	if _, err := resolveGoEnv(context.Background(), t.TempDir()); err != nil {
		t.Fatalf("resolveGoEnv(project): %v", err)
	}
	if _, err := resolveGoEnv(context.Background(), ""); err != nil {
		t.Fatalf("resolveGoEnv(\"\"): %v", err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("want two NET lines, got %d: %q", len(lines), buf.String())
	}
	for i, where := range []string{"in the project", "in unisupply's working directory"} {
		if !strings.HasPrefix(lines[i], "NET SUBPROCESS go env -json GOVERSION") || !strings.Contains(lines[i], where) ||
			!strings.Contains(lines[i], "GOTOOLCHAIN") {
			t.Errorf("line %d = %q, want a NET SUBPROCESS go env line %s naming GOTOOLCHAIN", i, lines[i], where)
		}
	}
}

func TestResolveGoEnv_BadDirFails(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go is not on PATH")
	}

	missing := filepath.Join(t.TempDir(), "does-not-exist")
	if _, err := resolveGoEnv(context.Background(), missing); err == nil {
		t.Error("resolveGoEnv in a missing directory returned no error")
	}
}
