// Package resolver handles dependency graph resolution.
package resolver

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"golang.org/x/mod/semver"

	"github.com/unidoc/unisupply/internal/netlog"
	"github.com/unidoc/unisupply/internal/safego"
	"github.com/unidoc/unisupply/pkg/offline"
	"github.com/unidoc/unisupply/pkg/parser"
	"github.com/unidoc/unisupply/pkg/progress"
)

// Dependency represents a resolved dependency with graph info.
type Dependency struct {
	Module         parser.Module `json:"module"`
	Direct         bool          `json:"direct,omitempty"`
	Depth          int           `json:"depth"`              // 0 = direct, 1 = one level transitive, etc.
	UsedBy         []string      `json:"used_by,omitempty"`  // module paths that depend on this
	Replaced       bool          `json:"replaced,omitempty"` // whether this module is replaced in go.mod
	TransitiveDeps int           `json:"transitive_deps"`    // how many dependencies this module itself pulls in

	// IsTestOnly is a three-state field indicating whether this module is
	// exclusively required for testing. It is derived from the main module's
	// own package graph (see classifyTestOnlyDeps), not from the module graph:
	//
	//   nil    - unknown. Classification was unavailable, the module is in
	//            neither package list (see InBuild), or a platform could not be
	//            listed and a test-only verdict could not be proven. A
	//            test-only discount MUST NOT fire on nil: under-discounting is
	//            safer than a silent wrong discount on an unverified
	//            classification.
	//   &false - confirmed production dependency: a package of this module is
	//            imported by non-test code of the main module on at least one
	//            GOOS.
	//   &true  - confirmed test-only dependency: imported by the main module's
	//            tests but by no production package on any GOOS.
	IsTestOnly *bool `json:"test_only,omitempty"`

	// InBuild is a three-state field indicating whether any package of this
	// module is compiled into the main module's production code or tests
	// (any of linux, darwin, windows on amd64 or arm64, with cgo on or off):
	//
	//   nil    - unknown: classification was unavailable; or the module was
	//            found by no list but the verdict is not safe to give (the
	//            main module requires it directly, so it may be imported only
	//            under a custom build tag; it is listed in the main go.mod and
	//            reachable in the module graph from such a requirement; or a
	//            platform could not be listed).
	//   &true  - at least one package of the module is in a production or test
	//            package list.
	//   &false - classification succeeded and no package of the module is in
	//            any list: it is in the module graph only (for example it is
	//            required by a dependency that the main module uses only in
	//            part, or only by a go 1.24 `tool` directive). Dependencies'
	//            own tests do not count.
	InBuild *bool `json:"in_build,omitempty"`

	// Platforms lists the GOOS values on which a production module is built
	// (on any listed GOARCH), sorted. It is set only when the module is in the
	// production package list of a strict subset of the GOOS values that were
	// listed, so a nil value means "all listed platforms" (or unknown), not
	// "none". It is left nil when any GOOS/GOARCH target could not be listed,
	// because a subset claim over a platform that was not observed cannot be
	// backed.
	Platforms []string `json:"platforms,omitempty"`
}

// Graph holds the resolved dependency graph.
type Graph struct {
	Root         string                 `json:"root"`
	Dependencies map[string]*Dependency `json:"dependencies"` // keyed by module path
	EdgeCount    int                    `json:"edge_count"`   // total edges in the dependency graph

	// Source says where the requirement edges came from (the Source* constants): only "go_mod_graph" lists every module's
	// own requirements. The other two list the main module's requirements only, so a consumer must not read their edges as
	// the whole graph.
	Source string `json:"source,omitempty"`

	// Notes holds informational messages from resolution that do not make the
	// results incomplete, such as per-package go list errors that leave module
	// classification unaffected. Resolve's warnings, by contrast, name a
	// degradation. Reports must show notes apart from warnings so a note is not
	// read as a scan limitation.
	Notes []string `json:"notes,omitempty"`

	// Packages is the production import graph of the scan target (see PackageGraph), kept so that a finding can name
	// the chain of imports that leads to a vulnerable package. It is listed with the CGO_ENABLED setting the go command
	// resolves, the one govulncheck scans with, or is the union of both listings when that cannot be used. It is not
	// serialized. It is nil with --direct-only,
	// when classification is unavailable (go list failed on every platform), and when the scan target is not one of
	// the listed targets (for example GOOS=freebsd or linux/386): no extra go list run is made for it.
	Packages *PackageGraph `json:"-"`
}

// Where Graph.Source's edges came from.
const (
	SourceGoModGraph    = "go_mod_graph"    // `go mod graph`: every module's own requirements
	SourceGoModRequires = "go_mod_requires" // go.mod's requirements only (the go command could not run), plus go.sum
	SourceDirectOnly    = "direct_only"     // direct requirements of go.mod only (--direct-only)
	SourceUnknown       = ""                // a graph built by hand
)

// Edge says that module From requires module To. Both are module paths; the selected version of each is in
// Graph.Dependencies (the main module has none).
type Edge struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// Edges returns the requirement edges of the graph, one per (module, requirement) pair of module paths, sorted by From and
// then To. The main module is a From like any other. They come from each dependency's UsedBy list, and only from the main module or a module of the graph: the go.sum
// fallback's placeholder requirer is not an edge (the module is still in Dependencies).
func (g *Graph) Edges() []Edge {
	var edges []Edge
	for _, to := range g.SortedPaths() {
		for _, from := range g.Dependencies[to].UsedBy {
			// only module paths: the go.sum fallback marks its modules with a "(from go.sum)" placeholder, not a requirer
			if _, known := g.Dependencies[from]; from != to && (from == g.Root || known) {
				edges = append(edges, Edge{From: from, To: to})
			}
		}
	}
	slices.SortFunc(edges, func(a, b Edge) int {
		if c := strings.Compare(a.From, b.From); c != 0 {
			return c
		}
		return strings.Compare(a.To, b.To)
	})
	return slices.Compact(edges)
}

// SortedPaths returns the module paths in Dependencies in ascending order.
// Dependencies is a map, so reports that range it directly would emit
// components in a different order on every run.
func (g *Graph) SortedPaths() []string {
	return slices.Sorted(maps.Keys(g.Dependencies))
}

// Resolve resolves the full dependency graph. It tries `go mod graph` first,
// falling back to parsing go.mod/go.sum if the Go toolchain is unavailable.
func Resolve(ctx context.Context, gomodPath string, directOnly bool) (*Graph, []string, error) {
	rep := progress.From(ctx)
	rep.Step("reading %s", gomodPath)
	gomod, err := parser.ParseGoMod(gomodPath)
	if err != nil {
		return nil, nil, err
	}

	var warnings []string
	graph := &Graph{
		Root:         gomod.ModulePath,
		Dependencies: make(map[string]*Dependency),
	}

	// Build set of direct dependency paths from go.mod (non-indirect require).
	directPaths := make(map[string]bool)
	for _, req := range gomod.Requirements {
		if !req.Indirect {
			directPaths[req.Path] = true
		}
	}

	if directOnly {
		graph.Source = SourceDirectOnly
		// Only include direct dependencies from go.mod.
		for _, req := range gomod.Requirements {
			if req.Indirect {
				continue
			}
			_, replaced := gomod.ReplacementFor(req.Path, req.Version)
			graph.Dependencies[req.Path] = &Dependency{
				Module:   req,
				Direct:   true,
				Depth:    0,
				UsedBy:   []string{gomod.ModulePath},
				Replaced: replaced,
			}
		}
		return graph, warnings, nil
	}

	// Try `go mod graph` for full transitive resolution.
	rep.Step("running go mod graph")
	err = resolveWithGoModGraph(ctx, gomodPath, graph, gomod, directPaths)
	if err != nil {
		warnings = append(warnings, fmt.Sprintf("Could not run 'go mod graph': %v. Falling back to go.mod/go.sum parsing (may miss transitive dependencies).", err))
		graph.Source = SourceGoModRequires
		// Fall back: add everything from go.mod.
		for _, req := range gomod.Requirements {
			_, replaced := gomod.ReplacementFor(req.Path, req.Version)
			graph.Dependencies[req.Path] = &Dependency{
				Module:   req,
				Direct:   !req.Indirect,
				Depth:    depthFromIndirect(req.Indirect),
				UsedBy:   []string{gomod.ModulePath},
				Replaced: replaced,
			}
		}
		// Try go.sum for additional transitive deps.
		sumPath := filepath.Join(filepath.Dir(gomodPath), "go.sum")
		if err := addFromGoSum(sumPath, graph, gomod); err != nil {
			warnings = append(warnings, fmt.Sprintf("Could not parse go.sum: %v", err))
		}
	}

	// Classify test-only and in-build deps from the main module's package
	// graph. This is a best-effort enrichment: if it fails (air-gapped CI,
	// vendor-only mode, network issue), IsTestOnly and InBuild stay nil on all
	// deps and a warning is appended so the caller knows the classification
	// cannot be applied. Tolerated package errors are only a note.
	listWarn, listNotes := classifyTestOnlyDeps(ctx, filepath.Dir(gomodPath), graph)
	if listWarn != "" {
		warnings = append(warnings, listWarn)
	}
	graph.Notes = append(graph.Notes, listNotes...)

	return graph, warnings, nil
}

func depthFromIndirect(indirect bool) int {
	if indirect {
		return 1
	}
	return 0
}

func resolveWithGoModGraph(ctx context.Context, gomodPath string, graph *Graph, gomod *parser.GoMod, directPaths map[string]bool) error {
	dir := filepath.Dir(gomodPath)
	netlog.Subprocess("go mod graph", offline.SubprocessNote("module proxy/VCS may be contacted by the go toolchain; see GOPROXY"))

	cmd := exec.CommandContext(ctx, "go", "mod", "graph")
	cmd.Dir = dir
	cmd.Env = offline.Env(os.Environ())

	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("go mod graph: %w", err)
	}

	// Parse all edges from go mod graph output.
	// Format: "parent@version child@version" (root has no @version).
	type edge struct {
		fromPath, fromVer string
		toPath, toVer     string
	}

	var edges []edge
	children := make(map[string][]string) // parent path -> []child paths
	parents := make(map[string][]string)  // child path -> []parent paths
	allModules := make(map[string]string) // path -> highest version seen (MVS)

	scanner := bufio.NewScanner(strings.NewReader(string(out)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) != 2 {
			continue
		}

		fromP := modulePath(parts[0])
		fromV := moduleVersion(parts[0])
		toP := modulePath(parts[1])
		toV := moduleVersion(parts[1])

		// Skip the "go" toolchain pseudo-dependency.
		if fromP == "go" || toP == "go" {
			continue
		}
		// Skip toolchain entries.
		if strings.HasPrefix(fromP, "toolchain") || strings.HasPrefix(toP, "toolchain") {
			continue
		}

		edges = append(edges, edge{fromPath: fromP, fromVer: fromV, toPath: toP, toVer: toV})

		// Track children (deduped by path).
		if !containsStr(children[fromP], toP) {
			children[fromP] = append(children[fromP], toP)
		}

		// Track parents.
		if !containsStr(parents[toP], fromP) {
			parents[toP] = append(parents[toP], fromP)
		}

		// Keep the highest version (Go MVS picks the max).
		if existing, ok := allModules[toP]; !ok || compareVersions(toV, existing) > 0 {
			allModules[toP] = toV
		}
	}

	graph.EdgeCount = len(edges)
	graph.Source = SourceGoModGraph

	// BFS from root to compute depth.
	depths := make(map[string]int)
	depths[gomod.ModulePath] = -1
	queue := []string{gomod.ModulePath}

	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]

		for _, child := range children[current] {
			if _, visited := depths[child]; !visited {
				depths[child] = depths[current] + 1
				queue = append(queue, child)
			}
		}
	}

	// Count how many deps each module itself pulls in.
	transitiveCounts := make(map[string]int)
	for modPath := range allModules {
		transitiveCounts[modPath] = len(children[modPath])
	}

	// Populate graph with ALL modules found in go mod graph.
	for modPath, version := range allModules {
		if modPath == gomod.ModulePath {
			continue
		}

		_, replaced := gomod.ReplacementFor(modPath, version)
		isDirect := directPaths[modPath]

		depth := 1 // default for modules not reached by BFS (shouldn't happen)
		if d, ok := depths[modPath]; ok && d >= 0 {
			depth = d
		}

		dep := &Dependency{
			Module: parser.Module{
				Path:     modPath,
				Version:  version,
				Indirect: !isDirect,
			},
			Direct:         isDirect,
			Depth:          depth,
			UsedBy:         parents[modPath],
			Replaced:       replaced,
			TransitiveDeps: transitiveCounts[modPath],
		}

		graph.Dependencies[modPath] = dep
	}

	return nil
}

// listGOOS and listGOARCH are the targets whose package graphs are unioned:
// every GOOS with every GOARCH. `go list` evaluates build constraints for one
// target at a time, so a module imported only from a _windows.go file is
// invisible on a darwin or linux host, and one imported only from an
// _amd64.go file is invisible on an arm64 host. Listing every pair makes the
// verdict independent of the machine the scan runs on. listGOOS is sorted, so
// Dependency.Platforms comes out sorted without a further pass.
var (
	listGOOS   = []string{"darwin", "linux", "windows"}
	listGOARCH = []string{"amd64", "arm64"}
)

// maxParallelLists bounds the concurrent `go list` subprocesses. Each one
// loads the whole package graph, so the limit keeps memory and cache
// contention modest while still overlapping the I/O-bound parts.
const maxParallelLists = 4

// listRun identifies one `go list` invocation.
type listRun struct {
	goos   string
	goarch string
	cgo    bool // CGO_ENABLED=1; false lists with CGO_ENABLED=0
	test   bool // include the main module's tests (-test)

	// graph asks for the package import graph too (see PackageGraph). It is set only on the production runs of the
	// scan target, both CGO settings, so the other runs keep the smaller output. Which of the two graphs is kept is
	// decided afterwards, from the CGO_ENABLED setting the go command resolves.
	graph bool
}

// listResult is the outcome of one listRun.
type listResult struct {
	// mods is the set of module paths of every package the run resolved. It
	// is valid positive evidence even when the run also reports unresolved
	// packages: a module that was seen is in the build.
	mods map[string]struct{}

	// unresolved holds the import paths that could not be mapped to a module
	// (no required module provides them, go.sum entry missing, lookup
	// disabled or failed). Each one hides a module, so the run cannot prove
	// anything about modules it did not see.
	unresolved []string

	// tolerated holds "package: reason" notes for per-package errors whose
	// module is still known, such as an unmatched //go:embed pattern.
	tolerated []string

	// roots and edges are the package import graph of the run: the main module's own packages (DepOnly false) and the
	// imports of every listed package. They are filled only when the run asked for them (listRun.graph).
	roots []string
	edges map[string][]string

	// err is a toolchain-level failure (the command did not run or exited
	// non-zero); mods is empty in that case.
	err error

	// needsModUpdate is set when the run failed, or left packages unresolved,
	// because go.mod or go.sum would have to be changed. It can only happen
	// under -mod=readonly (see listArgs).
	needsModUpdate bool
}

// platformList merges the runs of one GOOS/GOARCH target: production and test
// module sets are the union over CGO_ENABLED=0 and CGO_ENABLED=1.
type platformList struct {
	goos, goarch string
	prod, test   map[string]struct{}
	unresolved   []string
	err          error

	// pkgRuns holds the package graph of each production run that asked for one, by its CGO setting (see addGraph).
	pkgRuns map[bool]*runGraph

	// needsModUpdate is true when any run of this target reported that go.mod
	// or go.sum needs updating.
	needsModUpdate bool
}

// name is the target as "goos/goarch".
func (p *platformList) name() string {
	return p.goos + "/" + p.goarch
}

// clean reports whether every run for this target completed and mapped every
// package to a module. Only a clean platform can prove that a module is absent.
func (p *platformList) clean() bool {
	return p.err == nil && len(p.unresolved) == 0
}

// failure describes why the platform is not clean, for the warning text.
func (p *platformList) failure() string {
	if p.err != nil {
		return p.err.Error()
	}
	names := slices.Clone(p.unresolved)
	if len(names) > 3 {
		names = append(names[:3], "...")
	}
	return "unresolved packages: " + strings.Join(names, ", ")
}

// classifyTestOnlyDeps classifies each module in graph against the main
// module's own package graph. It sets Dependency.IsTestOnly, InBuild and
// Platforms and returns a warning and a note ("" when there is nothing to
// report). The warning names a degradation (a failed platform, or
// classification unavailable). The note names tolerated per-package errors,
// which leave the classification unaffected and so must not be presented as a
// limitation of the results.
//
// Two lists are taken per target platform, for each of linux, darwin and
// windows on amd64 and arm64, with CGO_ENABLED=0 and CGO_ENABLED=1 (the union
// of the cgo settings is what a build on that target may use):
//
//  1. Production: `go list -e -deps ./...`, the modules whose packages the main
//     module's non-test code imports, directly or transitively.
//  2. Production plus tests: `go list -e -deps -test ./...`, which adds only the
//     packages the main module's own tests import. It does not include the
//     tests of dependencies, whatever `go` version go.mod declares.
//
// `go list all` is deliberately not used. For go.mod files declaring go 1.16 or
// newer `all` and `all -test` yield the same modules, so a comparison can never
// report a test-only module; below go 1.16 `all` also includes packages needed
// by dependencies' own tests, which would classify them as production.
//
// A module in a production list on any platform is production (IsTestOnly
// &false). A module only in a test list is test-only (&true). Both are in the
// build (InBuild &true). A module in no list is outside the build (InBuild
// &false), with the exceptions below. Platforms records the GOOS values of a
// production module that is not built on every GOOS; GOARCH differences are
// unioned per GOOS and not reported.
//
// Known limit: a package behind a custom build tag (`//go:build integration`)
// is in no list. A module the main module requires directly (no `// indirect`)
// that no list contains may be imported only under such a tag, so it gets
// InBuild nil rather than &false. Every module reachable from such a
// requirement in the module graph (graph.Dependencies' UsedBy edges) gets nil
// too, since the tagged code may import it through that requirement, but only
// if the main go.mod lists it. This is "reachable from", not "reachable only
// through": for go 1.17 and newer, `go mod tidy` lists every module the tagged
// code needs as a `// indirect` requirement of the main module, so a module
// not listed there cannot be compiled by the tagged code and is classified
// from what is known (graph-only, InBuild &false). Before go 1.17 go.mod does
// not list every needed module, so there every reachable module stays nil.
// Other indirect modules are not guarded: the main module cannot import them
// directly, so graph-only is the likely cause.
//
// A module needed only by a go 1.24 `tool` directive is in no list either: a
// tool is built by `go tool`, not linked into the main module, so it is
// classified like any other module the build does not use.
//
// Failure handling. A platform is clean when all of its runs succeed and every
// package resolves to a module. With -e, a package whose module cannot be
// resolved is listed without a Module, so on its own it would make the module
// that provides it look absent from the build. Such a run is therefore treated
// as failed rather than tolerated; per-package errors with a known module (an
// unmatched //go:embed pattern) are tolerated and named in the note.
//
// A failing platform does not make classification unavailable for the others
// (a package that does not build on Windows must not blind a Linux scan):
// everything the failed runs did resolve still counts as positive evidence, and
// the platforms that succeeded classify the rest. What a failed platform
// cannot do is prove absence. If any platform failed, a module no list contains
// gets InBuild nil (it may be imported only on the platform that failed), a
// test-only verdict is withheld (the module may be production there) and
// Platforms is left nil (a subset claim needs every platform). Only when every
// platform fails is classification unavailable: all fields stay nil and the
// warning says so, because under-discounting is safer than a silent wrong
// discount on an unverified classification.
//
// The target whose production listing also gives graph.Packages (the chain graph behind import_path) is the platform
// the go command resolves in dir, read with go env before the listings together with the cgo setting that picks the
// listing (see PackageGraph). When go env fails, the platform is GOOS/GOARCH or unisupply's own (scanTarget) and the
// two cgo listings are merged. A merged chain graph carries a note saying why (PackageGraph.MergedNote).
func classifyTestOnlyDeps(ctx context.Context, dir string, graph *Graph) (warning string, notes []string) {
	// Offline runs the toolchain with GOPROXY=off, so `go list` fails whenever
	// the module cache is cold. That is the mode working as designed, not a
	// broken environment, so say so rather than report it as a fault.
	unavailable := func(failures []string, needsModUpdate bool) string {
		if offline.Enabled() && needsModUpdate {
			return "offline — go.mod or go.sum needs updating (go mod tidy); go list was run read-only so the project's go.mod and go.sum are not modified; test-only classification unavailable (IsTestOnly and InBuild will be nil for all deps)"
		}
		if offline.Enabled() {
			return "offline — go list could not resolve from the local module cache; test-only classification unavailable (IsTestOnly and InBuild will be nil for all deps)"
		}
		return fmt.Sprintf("go list failed on every platform; test-only classification unavailable (IsTestOnly and InBuild will be nil for all deps): %s", strings.Join(failures, "; "))
	}

	target, envErr := goEnvTarget(ctx, dir)
	if envErr != nil {
		target = goTarget{platform: scanTarget()}
	}
	platforms, tolerated := listPlatforms(ctx, dir, target.platform)

	var failed []string // "GOOS=x GOARCH=y (reason)"
	var okTargets []string
	needsModUpdate := false
	for _, p := range platforms {
		if p.clean() {
			okTargets = append(okTargets, p.name())
			continue
		}
		failed = append(failed, fmt.Sprintf("GOOS=%s GOARCH=%s (%s)", p.goos, p.goarch, p.failure()))
		needsModUpdate = needsModUpdate || p.needsModUpdate
	}
	if len(okTargets) == 0 {
		return unavailable(failed, needsModUpdate), nil
	}
	for _, p := range platforms {
		if p.name() == target.platform {
			// govulncheck scans with the cgo setting the go command resolves in the project, so the graph is that
			// listing's; otherwise the merged graph is used (see packageGraph) and its MergedNote says why.
			graph.Packages = p.packageGraph(target.cgo)
			if graph.Packages != nil {
				graph.Packages.MergedNote = mergedGraphNote(graph.Packages, target.cgo, envErr)
			}
		}
	}
	partial := len(failed) > 0

	// Require at least one module path: an empty result means go list succeeded
	// but produced nothing meaningful (for example no Go packages, or vendor
	// mode with an incomplete vendor directory). Treat it as unavailable rather
	// than classifying every dep as outside the build. A real listing always
	// contains the main module itself.
	listed := false
	for _, p := range platforms {
		if len(p.prod) > 0 || len(p.test) > 0 {
			listed = true
			break
		}
	}
	if !listed {
		return "go list returned no module paths; test-only classification unavailable", notes
	}

	// membership returns the GOOS values on which modPath is in a production
	// list (sorted, as platforms is ordered by GOOS) and whether it is in any
	// test list.
	membership := func(modPath string) (prodOn []string, inTest bool) {
		for _, p := range platforms {
			if _, ok := p.prod[modPath]; ok && !slices.Contains(prodOn, p.goos) {
				prodOn = append(prodOn, p.goos)
			}
			if _, ok := p.test[modPath]; ok {
				inTest = true
			}
		}
		return prodOn, inTest
	}

	// Modules reachable from a direct requirement that no list found (see the
	// build-tag note above). With a failed platform every unfound module is
	// already unknown, so this only matters when all platforms were listed.
	var belowUnknown map[string]bool
	if !partial {
		var seeds []string
		for modPath, dep := range graph.Dependencies {
			if !dep.Direct {
				continue
			}
			if prodOn, inTest := membership(modPath); len(prodOn) == 0 && !inTest {
				seeds = append(seeds, modPath)
			}
		}
		belowUnknown = reachableFrom(graph, seeds)
		// Limit the spreading to modules the main go.mod lists (see the
		// build-tag note above). Without a readable go.mod, or for a go.mod
		// below go 1.17 (which does not list every module the build needs),
		// the listing proves nothing and the unbounded rule stays.
		if listed := goModListed(dir); listed != nil {
			for modPath := range belowUnknown {
				if !listed[modPath] {
					delete(belowUnknown, modPath)
				}
			}
		}
	}

	for modPath, dep := range graph.Dependencies {
		prodOn, inTest := membership(modPath)

		inBuild := true
		switch {
		case len(prodOn) > 0:
			notTest := false
			dep.IsTestOnly = &notTest
			if !partial && len(prodOn) < len(listGOOS) {
				dep.Platforms = prodOn
			}
		case inTest:
			// A failed platform may build this module in production, so the
			// verdict is only given when every platform was listed.
			if !partial {
				testOnly := true
				dep.IsTestOnly = &testOnly
			}
		case partial || dep.Direct || belowUnknown[modPath]:
			// Not provably absent: see the failure handling and build-tag
			// notes above.
			continue
		default:
			inBuild = false
		}
		dep.InBuild = &inBuild
	}

	if partial {
		warning = fmt.Sprintf(
			"go list failed for %s; classified from %s only. Modules found on no platform are left unclassified (InBuild nil), and test-only and platform-restriction verdicts are withheld",
			strings.Join(failed, "; "), strings.Join(okTargets, ","))
	}
	if len(tolerated) > 0 {
		notes = append(notes, "go list reported package errors that do not affect module classification: "+strings.Join(tolerated, "; "))
	}
	return warning, notes
}

// goModListed returns the set of module paths the main go.mod requires (direct
// and // indirect). It returns nil when go.mod cannot be read or declares a go
// version below 1.17: before 1.17 go.mod lists only part of the modules the
// build needs, so absence from it proves nothing.
func goModListed(dir string) map[string]bool {
	gomod, err := parser.ParseGoMod(filepath.Join(dir, "go.mod"))
	if err != nil || !goVersionAtLeast(gomod.GoVersion, 1, 17) {
		return nil
	}
	listed := make(map[string]bool, len(gomod.Requirements))
	for _, req := range gomod.Requirements {
		listed[req.Path] = true
	}
	return listed
}

// goVersionAtLeast reports whether a go directive value ("1.21", "1.22.3")
// is at least major.minor. An empty or unparsable value is not.
func goVersionAtLeast(v string, major, minor int) bool {
	var maj, mnr int
	if _, err := fmt.Sscanf(v, "%d.%d", &maj, &mnr); err != nil {
		return false
	}
	return maj > major || (maj == major && mnr >= minor)
}

// reachableFrom returns every module reachable from seeds in the module graph,
// following the edges recorded in Dependency.UsedBy, seeds included. The main
// module is never entered: `go mod graph` can list an edge back to it (a
// dependency that requires an older version of the main module), and walking
// through it would reach every module in the graph.
func reachableFrom(graph *Graph, seeds []string) map[string]bool {
	if len(seeds) == 0 {
		return nil
	}
	children := make(map[string][]string)
	for modPath, dep := range graph.Dependencies {
		for _, parent := range dep.UsedBy {
			children[parent] = append(children[parent], modPath)
		}
	}
	seen := make(map[string]bool, len(seeds))
	queue := slices.Clone(seeds)
	for _, s := range seeds {
		seen[s] = true
	}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		for _, child := range children[current] {
			if child == graph.Root || seen[child] {
				continue
			}
			seen[child] = true
			queue = append(queue, child)
		}
	}
	return seen
}

// listRuns returns the runs of listPlatforms. The production runs of scanTarget ("goos/goarch"), if it is one of the
// listed targets, also list the package import graph.
func listRuns(scanTarget string) []listRun {
	runs := make([]listRun, 0, len(listGOOS)*len(listGOARCH)*4)
	for _, goos := range listGOOS {
		for _, goarch := range listGOARCH {
			for _, cgo := range []bool{false, true} {
				for _, test := range []bool{false, true} {
					graph := !test && goos+"/"+goarch == scanTarget
					runs = append(runs, listRun{goos: goos, goarch: goarch, cgo: cgo, test: test, graph: graph})
				}
			}
		}
	}
	return runs
}

// listPlatforms runs the production and test lists for every GOOS/GOARCH pair
// of listGOOS and listGOARCH with CGO_ENABLED=0 and CGO_ENABLED=1 (24 `go list`
// runs, at most maxParallelLists at once) and merges them per target, ordered
// by GOOS then GOARCH. It also returns the deduplicated, sorted per-package
// errors the runs tolerated. The production runs of target ("goos/goarch") also list the package graph.
func listPlatforms(ctx context.Context, dir, target string) (platforms []*platformList, tolerated []string) {
	runs := listRuns(target)

	results := make([]listResult, len(runs))
	sem := make(chan struct{}, maxParallelLists)
	var wg sync.WaitGroup
	var panics safego.Catcher
	for i, run := range runs {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer panics.Recover()
			defer func() { <-sem }()
			results[i] = listPackages(ctx, dir, run)
		}()
	}
	wg.Wait()
	panics.Repanic()

	byTarget := make(map[string]*platformList, len(listGOOS)*len(listGOARCH))
	platforms = make([]*platformList, 0, len(listGOOS)*len(listGOARCH))
	for _, goos := range listGOOS {
		for _, goarch := range listGOARCH {
			p := &platformList{goos: goos, goarch: goarch, prod: map[string]struct{}{}, test: map[string]struct{}{}}
			byTarget[p.name()] = p
			platforms = append(platforms, p)
		}
	}
	toleratedSet := make(map[string]struct{})
	for i, run := range runs {
		res, p := results[i], byTarget[run.goos+"/"+run.goarch]
		dst := p.prod
		if run.test {
			dst = p.test
		}
		maps.Copy(dst, res.mods)
		if run.graph {
			p.addGraph(run.cgo, res)
		}
		if res.err != nil && p.err == nil {
			p.err = res.err
		}
		p.needsModUpdate = p.needsModUpdate || res.needsModUpdate
		for _, u := range res.unresolved {
			if !slices.Contains(p.unresolved, u) {
				p.unresolved = append(p.unresolved, u)
			}
		}
		for _, n := range res.tolerated {
			toleratedSet[n] = struct{}{}
		}
	}
	for _, p := range platforms {
		slices.Sort(p.unresolved)
	}
	return platforms, slices.Sorted(maps.Keys(toleratedSet))
}

// listedPackage is the subset of `go list -json` output that classification
// reads.
type listedPackage struct {
	ImportPath string
	Standard   bool
	Module     *struct{ Path string }
	Error      *struct{ Err string }

	// Imports and DepOnly are listed only for the runs that feed the package graph (see listGraphFields).
	Imports []string
	DepOnly bool // false for the packages that ./... matched: the main module's own
}

// listFields selects the `go list -json` fields to emit; the full output is
// over a megabyte per run for a small module. EmbedFiles is requested only for
// its side effect: with a field selection, go list resolves //go:embed
// patterns, and so reports an unmatched one as a package Error, only when an
// embed field is asked for. Without it the error is silently dropped and the
// warning could not name the package.
const listFields = "ImportPath,Standard,Module,Error,EmbedFiles"

// listGraphFields is added to listFields on the runs that feed the package graph (listRun.graph).
const listGraphFields = ",Imports,DepOnly"

// listArgs builds the `go list` arguments for run.
//
// Offline mode adds -mod=readonly. offline.Env sets GOFLAGS=-mod=mod, which
// lets the toolchain add missing requirements and go.sum entries, so a scan
// would rewrite the scanned project's go.mod and go.sum, and the concurrent
// runs of listPlatforms could race on those files. A -mod flag on the command
// line takes precedence over the one in GOFLAGS. Online, the user's own
// environment decides, so nothing is added.
func listArgs(run listRun, readOnly bool) []string {
	args := []string{"list", "-e", "-deps"}
	if run.test {
		args = append(args, "-test")
	}
	if readOnly {
		args = append(args, "-mod=readonly")
	}
	fields := listFields
	if run.graph {
		fields += listGraphFields
	}
	return append(args, "-json="+fields, "./...")
}

// modUpdateMarkers are fragments of the go toolchain's messages that say go.mod
// or go.sum would have to change, which -mod=readonly forbids. They are matched
// against the toolchain's English message text, which has no structured
// equivalent in `go list -json`, so a toolchain that rewords them degrades to
// the generic offline warning. Observed on go1.26:
//
//   - "go: updates to go.mod needed, disabled by -mod=readonly; to update it: ..."
//     (stderr, non-zero exit);
//   - "cannot find module providing package P: import lookup disabled by
//     -mod=readonly";
//   - "missing go.sum entry for module providing package P ...";
//   - "module M provides package P and is replaced but not required ...".
//
// The cold-cache failure ("module lookup disabled by GOPROXY=off") matches none
// of them.
var modUpdateMarkers = []string{
	"disabled by -mod=readonly",
	"missing go.sum entry",
	"is replaced but not required",
}

// needsModUpdate reports whether a go list message says go.mod or go.sum needs
// updating.
func needsModUpdate(msg string) bool {
	return slices.ContainsFunc(modUpdateMarkers, func(m string) bool {
		return strings.Contains(msg, m)
	})
}

// listPackages runs one `go list -e -deps [-test] ./...` for run in dir.
//
// -e keeps per-package errors from failing the whole listing. Whether an error
// is tolerable is decided structurally: every package that resolved carries a
// Module (standard library packages excepted), so a non-standard package with
// an Error and no Module is one whose module could not be resolved. Packages
// with an Error and a Module (an unmatched //go:embed pattern, a build
// constraint excluding all files on this GOOS) are tolerated and noted.
func listPackages(ctx context.Context, dir string, run listRun) listResult {
	cgo := "0"
	if run.cgo {
		cgo = "1"
	}
	args := listArgs(run, offline.Enabled())

	netlog.Subprocess(
		fmt.Sprintf("GOOS=%s GOARCH=%s CGO_ENABLED=%s go %s", run.goos, run.goarch, cgo, strings.Join(args, " ")),
		offline.SubprocessNote("module proxy/VCS may be contacted by the go toolchain; see GOPROXY"),
	)

	// offline.Env returns nil when offline mode is off, meaning "inherit"; the
	// platform variables must still be set then, so start from the parent's
	// environment. They are appended last because exec.Cmd resolves duplicate
	// keys last-wins, so they override anything inherited.
	env := offline.Env(os.Environ())
	if env == nil {
		env = os.Environ()
	}
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = dir
	cmd.Env = append(slices.Clone(env), "GOOS="+run.goos, "GOARCH="+run.goarch, "CGO_ENABLED="+cgo)

	out, err := cmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			needsUpdate := needsModUpdate(string(exitErr.Stderr))
			if msg := firstLine(string(exitErr.Stderr)); msg != "" {
				err = fmt.Errorf("%w: %s", err, msg)
			}
			return listResult{err: err, needsModUpdate: needsUpdate}
		}
		return listResult{err: err}
	}

	res := listResult{mods: make(map[string]struct{})}
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var pkg listedPackage
		if err := dec.Decode(&pkg); err != nil {
			if !errors.Is(err, io.EOF) {
				res.err = fmt.Errorf("decoding go list output: %w", err)
			}
			break
		}
		if pkg.Module != nil && pkg.Module.Path != "" {
			res.mods[pkg.Module.Path] = struct{}{}
		}
		if run.graph {
			if !pkg.DepOnly {
				res.roots = append(res.roots, pkg.ImportPath)
			}
			if len(pkg.Imports) > 0 {
				if res.edges == nil {
					res.edges = make(map[string][]string)
				}
				res.edges[pkg.ImportPath] = pkg.Imports
			}
		}
		if pkg.Error == nil {
			continue
		}
		if pkg.Module == nil && !pkg.Standard {
			res.unresolved = append(res.unresolved, pkg.ImportPath)
			res.needsModUpdate = res.needsModUpdate || needsModUpdate(pkg.Error.Err)
			continue
		}
		res.tolerated = append(res.tolerated, fmt.Sprintf("%s: %s", pkg.ImportPath, firstLine(pkg.Error.Err)))
	}
	return res
}

// firstLine returns the first non-empty line of s, trimmed. go list errors can
// span several lines of remediation advice that does not belong in a warning.
func firstLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			return line
		}
	}
	return ""
}

func addFromGoSum(sumPath string, graph *Graph, gomod *parser.GoMod) error {
	entries, err := parser.ParseGoSum(sumPath)
	if err != nil {
		return err
	}

	for _, entry := range entries {
		if entry.Path == gomod.ModulePath {
			continue
		}
		if _, exists := graph.Dependencies[entry.Path]; exists {
			continue
		}

		_, replaced := gomod.ReplacementFor(entry.Path, entry.Version)
		graph.Dependencies[entry.Path] = &Dependency{
			Module: parser.Module{
				Path:     entry.Path,
				Version:  entry.Version,
				Indirect: true,
			},
			Direct:   false,
			Depth:    1,
			UsedBy:   []string{"(from go.sum)"},
			Replaced: replaced,
		}
	}

	return nil
}

func modulePath(s string) string {
	at := strings.Index(s, "@")
	if at < 0 {
		return s
	}
	return s[:at]
}

func moduleVersion(s string) string {
	at := strings.Index(s, "@")
	if at < 0 {
		return ""
	}
	return s[at+1:]
}

// compareVersions compares Go module versions using semver semantics.
// Fixes the lexical compare bug where v1.9.0 > v1.10.0 incorrectly.
func compareVersions(a, b string) int {
	return semver.Compare(a, b)
}

func containsStr(ss []string, s string) bool {
	for _, v := range ss {
		if v == s {
			return true
		}
	}
	return false
}

// DirectCount returns the number of direct dependencies.
func (g *Graph) DirectCount() int {
	count := 0
	for _, dep := range g.Dependencies {
		if dep.Direct {
			count++
		}
	}
	return count
}

// TransitiveCount returns the number of transitive (indirect) dependencies.
func (g *Graph) TransitiveCount() int {
	count := 0
	for _, dep := range g.Dependencies {
		if !dep.Direct {
			count++
		}
	}
	return count
}

// TotalEdges returns the number of edges in the dependency graph.
func (g *Graph) TotalEdges() int {
	return g.EdgeCount
}
