package resolver

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"runtime"
	"slices"

	"github.com/unidoc/unisupply/internal/netlog"
	"github.com/unidoc/unisupply/pkg/offline"
)

// PackageGraph is the production import graph of the main module's packages on one target, from go list.
//
// It is the graph govulncheck analyses: no test files, the GOOS/GOARCH and the CGO_ENABLED setting the go command
// resolves in the project (go env), which govulncheck inherits. When that CGO_ENABLED listing failed or listed no
// package of the main module, or the setting could not be read, it is the union of the CGO_ENABLED=0 and
// CGO_ENABLED=1 listings instead, may then contain a chain through a file the scan did not compile, and MergedNote
// says so. Nothing in it is stored with the analysis.
type PackageGraph struct {
	Platform   string              // "goos/goarch"
	CgoEnabled string              // "0" or "1": the CGO_ENABLED listing the graph comes from; "" when the two listings were merged
	Roots      []string            // the main module's packages (DepOnly false), sorted
	Imports    map[string][]string // import path -> sorted, deduplicated imports
	// MergedNote says that the graph is the merged one and why; "" for the graph of one listing. It is not added to
	// Graph.Notes: the caller adds it once a finding's import_path comes from this graph, so a scan that names no
	// chain does not carry it.
	MergedNote string
}

// ShortestImportPath returns the shortest chain of imports from one of the main module's packages to the nearest of
// targets: the first entry is a root, the last is the target it reached. A root that is itself a target is a chain of
// one. It returns nil when no target is reachable, and for a nil graph.
//
// The search starts from the roots in sorted order and follows each package's imports in sorted order, so the same graph
// always gives the same chain when several have the same length. An import with no entry of its own (cgo's "C") ends
// that branch.
func (g *PackageGraph) ShortestImportPath(targets []string) []string {
	if g == nil || len(targets) == 0 {
		return nil
	}
	want := make(map[string]struct{}, len(targets))
	for _, t := range targets {
		want[t] = struct{}{}
	}

	// parent[p] is the package that first reached p; a root has no parent.
	parent := make(map[string]string, len(g.Imports))
	queue := make([]string, 0, len(g.Roots))
	for _, r := range g.Roots {
		if _, dup := parent[r]; !dup {
			parent[r] = ""
			queue = append(queue, r)
		}
	}
	for i := 0; i < len(queue); i++ {
		pkg := queue[i]
		if _, ok := want[pkg]; ok {
			var chain []string
			for p := pkg; ; p = parent[p] {
				chain = append(chain, p)
				if parent[p] == "" {
					break
				}
			}
			slices.Reverse(chain)
			return chain
		}
		for _, next := range g.Imports[pkg] {
			if _, seen := parent[next]; !seen {
				parent[next] = pkg
				queue = append(queue, next)
			}
		}
	}
	return nil
}

// scanTarget is the "goos/goarch" of the fallback rule, used when go env cannot be read: GOOS and GOARCH from the
// environment, otherwise the running binary's. It repeats the fallback of scanner.scanPlatform
// (pkg/scanner/scaninfo.go), which resolver cannot import. The runner compares Graph.Packages.Platform with
// ScanInfo.Platform before it uses the graph, so a drift between the two rules leaves a finding without a chain instead
// of giving it a wrong one.
func scanTarget() string {
	goos, goarch := os.Getenv("GOOS"), os.Getenv("GOARCH")
	if goos == "" {
		goos = runtime.GOOS
	}
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	return goos + "/" + goarch
}

// goTarget is what the go command resolves in the project directory for a build: the platform and the cgo setting
// govulncheck scans with.
type goTarget struct {
	platform string // "goos/goarch"
	cgo      string // CGO_ENABLED as go env prints it: "0" or "1", anything else is unusable
}

// goEnvTarget reads the goTarget of dir. It is a variable so that a test can make it fail.
var goEnvTarget = readGoEnvTarget

// readGoEnvTarget returns GOOS, GOARCH and CGO_ENABLED as `go env` prints them in dir, so a `go env -w` setting, the
// toolchain's own platform and the cgo default the go command applies (off without a C compiler or in a cross build)
// count. It runs in the environment of the listings without their per-run GOOS, GOARCH and CGO_ENABLED, which is the
// environment govulncheck inherits. It runs before the listings, so it can be the go command that downloads the
// toolchain go.mod names (GOTOOLCHAIN), and is logged like them. It fails when go env fails or prints no GOOS or
// GOARCH; the cgo value is returned as printed.
func readGoEnvTarget(ctx context.Context, dir string) (goTarget, error) {
	netlog.Subprocess("go env -json GOOS GOARCH CGO_ENABLED",
		offline.SubprocessNote("reads the target platform and cgo setting; may download the Go toolchain go.mod names, see GOTOOLCHAIN"))

	env := offline.Env(os.Environ())
	if env == nil {
		env = os.Environ()
	}
	cmd := exec.CommandContext(ctx, "go", "env", "-json", "GOOS", "GOARCH", "CGO_ENABLED")
	cmd.Dir = dir
	cmd.Env = env
	out, err := cmd.Output()
	if err != nil {
		return goTarget{}, fmt.Errorf("go env: %w", err)
	}
	var v struct {
		GoOS       string `json:"GOOS"`
		GoArch     string `json:"GOARCH"`
		CgoEnabled string `json:"CGO_ENABLED"`
	}
	if err := json.Unmarshal(out, &v); err != nil {
		return goTarget{}, fmt.Errorf("decoding go env output: %w", err)
	}
	if v.GoOS == "" || v.GoArch == "" {
		return goTarget{}, fmt.Errorf("go env printed GOOS %q and GOARCH %q", v.GoOS, v.GoArch)
	}
	return goTarget{platform: v.GoOS + "/" + v.GoArch, cgo: v.CgoEnabled}, nil
}

// mergedGraphNote returns PackageGraph.MergedNote for a chain graph built from the union of both CGO listings, saying
// why: envErr is the go env failure, cgo the setting it printed. It returns "" when pg is nil or comes from one listing.
func mergedGraphNote(pg *PackageGraph, cgo string, envErr error) string {
	if pg == nil || pg.CgoEnabled != "" {
		return ""
	}
	var why string
	switch {
	case envErr != nil:
		why = fmt.Sprintf("the scan's settings could not be read (%v), so the platform is taken from GOOS and GOARCH or unisupply's own", envErr)
	case cgo != "0" && cgo != "1":
		why = fmt.Sprintf("go env printed CGO_ENABLED=%q", cgo)
	default:
		why = fmt.Sprintf("the CGO_ENABLED=%s listing failed or listed no package of the main module", cgo)
	}
	return fmt.Sprintf("import_path on %s comes from the CGO_ENABLED=0 and CGO_ENABLED=1 listings merged, because %s; a chain may run through a file the scan did not compile", pg.Platform, why)
}

// runGraph is the package graph of one listing run.
type runGraph struct {
	roots  map[string]struct{}
	edges  map[string]map[string]struct{}
	failed bool // the run did not complete (a toolchain-level failure)
}

// addGraph records the package graph of one production run of the target, by its CGO setting.
func (p *platformList) addGraph(cgo bool, res listResult) {
	if p.pkgRuns == nil {
		p.pkgRuns = make(map[bool]*runGraph, 2)
	}
	rg := &runGraph{
		roots:  make(map[string]struct{}, len(res.roots)),
		edges:  make(map[string]map[string]struct{}, len(res.edges)),
		failed: res.err != nil,
	}
	for _, r := range res.roots {
		rg.roots[r] = struct{}{}
	}
	for pkg, imports := range res.edges {
		set := make(map[string]struct{}, len(imports))
		for _, imp := range imports {
			set[imp] = struct{}{}
		}
		rg.edges[pkg] = set
	}
	p.pkgRuns[cgo] = rg
}

// packageGraph returns the target's package graph for the CGO_ENABLED setting cgo ("0" or "1", as the go command
// resolves it): the listing of that setting when its run completed and listed a package of the main module. Otherwise,
// including when cgo is "" because the setting could not be read or is any other value, it is the union of both
// listings and CgoEnabled is "". It returns nil when no run listed a package of the main module.
func (p *platformList) packageGraph(cgo string) *PackageGraph {
	var use []*runGraph
	picked := ""
	if cgo == "0" || cgo == "1" {
		if rg := p.pkgRuns[cgo == "1"]; rg != nil && !rg.failed && len(rg.roots) > 0 {
			use, picked = []*runGraph{rg}, cgo
		}
	}
	if use == nil {
		for _, rg := range p.pkgRuns {
			use = append(use, rg)
		}
	}

	roots := make(map[string]struct{})
	edges := make(map[string]map[string]struct{})
	for _, rg := range use {
		maps.Copy(roots, rg.roots)
		for pkg, imports := range rg.edges {
			set := edges[pkg]
			if set == nil {
				set = make(map[string]struct{}, len(imports))
				edges[pkg] = set
			}
			maps.Copy(set, imports)
		}
	}
	if len(roots) == 0 {
		return nil
	}
	pg := &PackageGraph{
		Platform:   p.name(),
		CgoEnabled: picked,
		Roots:      slices.Sorted(maps.Keys(roots)),
		Imports:    make(map[string][]string, len(edges)),
	}
	for pkg, set := range edges {
		pg.Imports[pkg] = slices.Sorted(maps.Keys(set))
	}
	return pg
}
