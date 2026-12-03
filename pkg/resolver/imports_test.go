package resolver

import (
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// hostTarget is the "goos/goarch" the test binary was built for. It sets GOOS and
// GOARCH to it, so that the target go env resolves (and the scanTarget()
// fallback) is that one too; setGoEnv turns the GOENV file off. Clearing them
// would not do: go env then prints the toolchain's own platform, which differs
// from the binary's in a cross-arch run (GOARCH=amd64 go test on an arm64 Mac).
// It skips the test when the target is not one of the listed targets.
func hostTarget(t *testing.T) string {
	t.Helper()
	t.Setenv("GOOS", runtime.GOOS)
	t.Setenv("GOARCH", runtime.GOARCH)
	host := runtime.GOOS + "/" + runtime.GOARCH
	if !slices.Contains(listTargets(), host) {
		t.Skipf("host target %s is not one of the listed targets", host)
	}
	return host
}

// listTargets is every target listPlatforms lists, as "goos/goarch".
func listTargets() []string {
	var out []string
	for _, goos := range listGOOS {
		for _, goarch := range listGOARCH {
			out = append(out, goos+"/"+goarch)
		}
	}
	return out
}

// resolveImports writes fx and stubs, adds the package files in extra (paths
// relative to the directory that holds main and the stubs) and runs Resolve.
func resolveImports(t *testing.T, fx fixture, stubs map[string]stubOpts, extra map[string]string, directOnly bool) *Graph {
	t.Helper()
	mainDir := writeFixture(t, fx, stubs)
	for path, content := range extra {
		write(t, filepath.Join(filepath.Dir(mainDir), path), content)
	}
	g, _, err := Resolve(context.Background(), filepath.Join(mainDir, "go.mod"), directOnly)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	return g
}

func imp(paths ...string) string {
	var b strings.Builder
	for _, p := range paths {
		b.WriteString("import _ \"" + p + "\"\n")
	}
	return b.String()
}

// TestResolvePackageGraphChain checks that Resolve keeps the production import
// graph of the scan target and finds the chain from the main module's package
// through a dependency to a package of a second dependency.
func TestResolvePackageGraphChain(t *testing.T) {
	host := hostTarget(t)
	g := resolveImports(t,
		fixture{
			direct:   []string{"a"},
			indirect: []string{"b"},
			files:    map[string]string{"cmd/x/main.go": "package main\n\n" + imp("example.com/a") + "\nfunc main() {}\n"},
		},
		map[string]stubOpts{"a": {requires: []string{"b"}}, "b": {}},
		map[string]string{
			"a/a.go":         "package a\n\n" + imp("example.com/b/vuln"),
			"b/vuln/vuln.go": "package vuln\n",
		},
		false,
	)

	if g.Packages == nil {
		t.Fatal("Graph.Packages is nil, want the scan target's package graph")
	}
	if g.Packages.Platform != host {
		t.Errorf("Platform = %q, want %q", g.Packages.Platform, host)
	}
	if g.Packages.CgoEnabled != "0" && g.Packages.CgoEnabled != "1" {
		t.Errorf("CgoEnabled = %q, want the setting the go command resolves", g.Packages.CgoEnabled)
	}
	if want := []string{"example.com/main/cmd/x"}; !slices.Equal(g.Packages.Roots, want) {
		t.Errorf("Roots = %v, want %v", g.Packages.Roots, want)
	}
	got := g.Packages.ShortestImportPath([]string{"example.com/b/vuln"})
	want := []string{"example.com/main/cmd/x", "example.com/a", "example.com/b/vuln"}
	if !slices.Equal(got, want) {
		t.Errorf("ShortestImportPath = %v, want %v", got, want)
	}
	// A package the project does not import has no chain.
	if got := g.Packages.ShortestImportPath([]string{"example.com/b"}); got != nil {
		t.Errorf("ShortestImportPath(unimported package) = %v, want nil", got)
	}
}

// TestResolvePackageGraphTieIsStable checks that two chains of the same length
// resolve to the same one on every call and on every listing: the first root
// in sorted order, then the first import in sorted order.
func TestResolvePackageGraphTieIsStable(t *testing.T) {
	hostTarget(t)
	g := resolveImports(t,
		fixture{
			direct:   []string{"a", "c"},
			indirect: []string{"b"},
			files: map[string]string{
				"cmd/y/main.go": "package main\n\n" + imp("example.com/c") + "\nfunc main() {}\n",
				"cmd/x/main.go": "package main\n\n" + imp("example.com/c", "example.com/a") + "\nfunc main() {}\n",
			},
		},
		map[string]stubOpts{"a": {requires: []string{"b"}}, "b": {}, "c": {requires: []string{"b"}}},
		map[string]string{
			"a/a.go":         "package a\n\n" + imp("example.com/b/vuln"),
			"c/c.go":         "package c\n\n" + imp("example.com/b/vuln"),
			"b/vuln/vuln.go": "package vuln\n",
		},
		false,
	)
	if g.Packages == nil {
		t.Fatal("Graph.Packages is nil")
	}
	if want := []string{"example.com/main/cmd/x", "example.com/main/cmd/y"}; !slices.Equal(g.Packages.Roots, want) {
		t.Fatalf("Roots = %v, want sorted %v", g.Packages.Roots, want)
	}
	want := []string{"example.com/main/cmd/x", "example.com/a", "example.com/b/vuln"}
	for i := range 5 {
		if got := g.Packages.ShortestImportPath([]string{"example.com/b/vuln"}); !slices.Equal(got, want) {
			t.Fatalf("call %d: ShortestImportPath = %v, want %v", i, got, want)
		}
	}
}

// TestResolvePackageGraphProductionOnly checks that a package imported only
// from a _test.go file of the main module is not in the graph.
func TestResolvePackageGraphProductionOnly(t *testing.T) {
	hostTarget(t)
	g := resolveImports(t,
		fixture{
			direct:   []string{"a"},
			indirect: []string{"b"},
			files: map[string]string{
				"cmd/x/main.go":      "package main\n\n" + imp("example.com/a") + "\nfunc main() {}\n",
				"cmd/x/main_test.go": "package main\n\n" + imp("example.com/b/vuln"),
			},
		},
		map[string]stubOpts{"a": {}, "b": {}},
		map[string]string{"b/vuln/vuln.go": "package vuln\n"},
		false,
	)
	if g.Packages == nil {
		t.Fatal("Graph.Packages is nil")
	}
	if got := g.Packages.ShortestImportPath([]string{"example.com/b/vuln"}); got != nil {
		t.Errorf("ShortestImportPath(test-only import) = %v, want nil", got)
	}
	if got := g.Packages.ShortestImportPath([]string{"example.com/a"}); len(got) != 2 {
		t.Errorf("ShortestImportPath(production import) = %v, want a two-package chain", got)
	}
}

func TestResolvePackageGraphDirectOnly(t *testing.T) {
	hostTarget(t)
	g := resolveImports(t,
		fixture{
			direct: []string{"a"},
			files:  map[string]string{"main.go": "package main\n\n" + imp("example.com/a") + "\nfunc main() {}\n"},
		},
		map[string]stubOpts{"a": {}}, nil, true)
	if g.Packages != nil {
		t.Errorf("Graph.Packages = %+v with directOnly, want nil", g.Packages)
	}
}

// TestResolvePackageGraphUnlistedTarget checks decision D2: a scan target that
// is not one of the listed targets gets no package graph, and the
// classification is unaffected.
func TestResolvePackageGraphUnlistedTarget(t *testing.T) {
	setGoEnv(t)
	t.Setenv("GOOS", "freebsd")
	t.Setenv("GOARCH", "amd64")
	g := resolveImports(t,
		fixture{
			direct: []string{"a"},
			files:  map[string]string{"main.go": "package main\n\n" + imp("example.com/a") + "\nfunc main() {}\n"},
		},
		map[string]stubOpts{"a": {}}, nil, false)
	if g.Packages != nil {
		t.Errorf("Graph.Packages = %+v for an unlisted target, want nil", g.Packages)
	}
	wantState(t, g, "a", "false", "true")
}

func TestShortestImportPath(t *testing.T) {
	g := &PackageGraph{
		Platform: "linux/amd64",
		Roots:    []string{"app/cmd/a", "app/cmd/b"},
		Imports: map[string][]string{
			"app/cmd/a": {"dep/one", "dep/two"},
			"app/cmd/b": {"dep/two", "dep/four"},
			"dep/one":   {"dep/three"},
			"dep/two":   {"dep/three", "dep/five"},
			"dep/three": {"deep/target"},
			"dep/five":  {"deep/target", "dep/six"},
			"dep/six":   {"deep/far"},
			"deep/far":  {"deep/farther"},
			// an import without a node of its own, like cgo's "C"
			"dep/four": {"C"},
		},
	}
	tests := []struct {
		name    string
		g       *PackageGraph
		targets []string
		want    []string
	}{
		{"nil graph", nil, []string{"deep/target"}, nil},
		{"empty graph", &PackageGraph{}, []string{"deep/target"}, nil},
		{"no targets", g, nil, nil},
		{"unreachable", g, []string{"nowhere/pkg"}, nil},
		{"tie goes to the first root and first import", g, []string{"deep/target"}, []string{"app/cmd/a", "dep/one", "dep/three", "deep/target"}},
		{"a root is its own chain", g, []string{"app/cmd/b"}, []string{"app/cmd/b"}},
		{"a root wins over a deeper target", g, []string{"deep/target", "app/cmd/b"}, []string{"app/cmd/b"}},
		{"nearest of several targets", g, []string{"deep/farther", "dep/five"}, []string{"app/cmd/a", "dep/two", "dep/five"}},
		{"a target equally near in two roots: the first root", g, []string{"dep/two"}, []string{"app/cmd/a", "dep/two"}},
		{"a missing node is tolerated", g, []string{"C"}, []string{"app/cmd/b", "dep/four", "C"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for range 3 {
				if got := tt.g.ShortestImportPath(tt.targets); !slices.Equal(got, tt.want) {
					t.Fatalf("ShortestImportPath(%v) = %v, want %v", tt.targets, got, tt.want)
				}
			}
		})
	}
}

// TestShortestImportPathCycle checks that an import cycle (possible with -e
// listings of broken code) ends the search instead of looping.
func TestShortestImportPathCycle(t *testing.T) {
	g := &PackageGraph{
		Roots:   []string{"app"},
		Imports: map[string][]string{"app": {"a"}, "a": {"b"}, "b": {"a"}},
	}
	if got := g.ShortestImportPath([]string{"nowhere"}); got != nil {
		t.Errorf("ShortestImportPath = %v, want nil", got)
	}
	if got, want := g.ShortestImportPath([]string{"b"}), []string{"app", "a", "b"}; !slices.Equal(got, want) {
		t.Errorf("ShortestImportPath = %v, want %v", got, want)
	}
}

// TestPlatformPackageGraph checks how a target's runs become one graph: the listing of the CGO setting asked for when
// that run succeeded and listed packages, otherwise the union of both runs, sorted and deduplicated.
func TestPlatformPackageGraph(t *testing.T) {
	cgoOff := listResult{
		roots: []string{"app/z", "app/a"},
		edges: map[string][]string{"app/a": {"x", "y"}, "app/z": {"y"}},
	}
	cgoOn := listResult{
		roots: []string{"app/a", "app/cgo"},
		edges: map[string][]string{"app/a": {"y", "w"}, "app/cgo": {"C"}},
	}
	build := func(off, on listResult) *platformList {
		p := &platformList{goos: "linux", goarch: "amd64"}
		p.addGraph(false, off)
		p.addGraph(true, on)
		return p
	}

	t.Run("each setting gets its own run", func(t *testing.T) {
		p := build(cgoOff, cgoOn)
		pg := p.packageGraph("0")
		if pg == nil || pg.Platform != "linux/amd64" || pg.CgoEnabled != "0" {
			t.Fatalf("packageGraph(0) = %+v, want the linux/amd64 graph of CGO 0", pg)
		}
		if want := []string{"app/a", "app/z"}; !slices.Equal(pg.Roots, want) {
			t.Errorf("Roots = %v, want %v", pg.Roots, want)
		}
		if want := []string{"x", "y"}; !slices.Equal(pg.Imports["app/a"], want) {
			t.Errorf("Imports[app/a] = %v, want %v", pg.Imports["app/a"], want)
		}
		pg = p.packageGraph("1")
		if pg == nil || pg.CgoEnabled != "1" {
			t.Fatalf("packageGraph(1) = %+v, want the graph of CGO 1", pg)
		}
		if want := []string{"app/a", "app/cgo"}; !slices.Equal(pg.Roots, want) {
			t.Errorf("Roots = %v, want %v", pg.Roots, want)
		}
		if want := []string{"w", "y"}; !slices.Equal(pg.Imports["app/a"], want) {
			t.Errorf("Imports[app/a] = %v, want %v", pg.Imports["app/a"], want)
		}
	})

	merged := func(t *testing.T, pg *PackageGraph) {
		t.Helper()
		if pg == nil {
			t.Fatal("packageGraph() = nil, want the merged graph")
		}
		if pg.CgoEnabled != "" {
			t.Errorf("CgoEnabled = %q, want empty for the merged graph", pg.CgoEnabled)
		}
		if want := []string{"app/a", "app/cgo", "app/z"}; !slices.Equal(pg.Roots, want) {
			t.Errorf("Roots = %v, want %v", pg.Roots, want)
		}
		if want := []string{"w", "x", "y"}; !slices.Equal(pg.Imports["app/a"], want) {
			t.Errorf("Imports[app/a] = %v, want %v", pg.Imports["app/a"], want)
		}
	}

	t.Run("no setting resolved: merged", func(t *testing.T) {
		merged(t, build(cgoOff, cgoOn).packageGraph(""))
	})
	t.Run("the matching run failed: merged", func(t *testing.T) {
		failed := cgoOff
		failed.err = errors.New("a run failed")
		merged(t, build(failed, cgoOn).packageGraph("0"))
	})
	t.Run("the matching run listed nothing: merged", func(t *testing.T) {
		pg := build(listResult{}, cgoOn).packageGraph("0")
		if pg == nil || pg.CgoEnabled != "" || !slices.Equal(pg.Roots, cgoOn.roots) {
			t.Errorf("packageGraph(0) = %+v, want the merged graph (here CGO 1's packages)", pg)
		}
	})
	t.Run("the other run failed: the matching one is used", func(t *testing.T) {
		failed := cgoOn
		failed.err = errors.New("a run failed")
		if pg := build(cgoOff, failed).packageGraph("0"); pg == nil || pg.CgoEnabled != "0" {
			t.Errorf("packageGraph(0) = %+v, want the graph of CGO 0", pg)
		}
	})
	t.Run("an unknown setting: merged", func(t *testing.T) {
		merged(t, build(cgoOff, cgoOn).packageGraph("2"))
	})
	t.Run("no listed package: nil", func(t *testing.T) {
		for _, cgo := range []string{"", "0", "1"} {
			if pg := (&platformList{goos: "linux", goarch: "amd64"}).packageGraph(cgo); pg != nil {
				t.Errorf("packageGraph(%q) with no listed package = %+v, want nil", cgo, pg)
			}
		}
	})
}

// cgoFixture is a main module whose cmd/x imports stub dependency a (a long way to b/vuln) and internal/cg, whose
// //go:build cgo file imports b/vuln directly. With cgo the shortest chain starts at internal/cg (every package of the
// main module is a root); without it the chain runs from cmd/x through a.
func cgoFixture() (fixture, map[string]stubOpts, map[string]string) {
	return fixture{
			direct:   []string{"a"},
			indirect: []string{"b"},
			files: map[string]string{
				"cmd/x/main.go":         "package main\n\n" + imp("example.com/a", "example.com/main/internal/cg") + "\nfunc main() {}\n",
				"internal/cg/cg.go":     "package cg\n",
				"internal/cg/cg_cgo.go": "//go:build cgo\n\npackage cg\n\n" + imp("example.com/b/vuln"),
			},
		},
		map[string]stubOpts{"a": {requires: []string{"b"}}, "b": {}},
		map[string]string{
			"a/a.go":         "package a\n\n" + imp("example.com/a/mid"),
			"a/mid/mid.go":   "package mid\n\n" + imp("example.com/b/vuln"),
			"b/vuln/vuln.go": "package vuln\n",
		}
}

// TestResolvePackageGraphFollowsCgo checks that the chain comes from the listing of the CGO setting the go command
// resolves, which is what govulncheck scans with, and not from the union of both listings.
func TestResolvePackageGraphFollowsCgo(t *testing.T) {
	hostTarget(t)
	const vuln = "example.com/b/vuln"
	viaA := []string{"example.com/main/cmd/x", "example.com/a", "example.com/a/mid", vuln}
	viaCg := []string{"example.com/main/internal/cg", vuln} // a root itself: every package of the main module is one

	for _, tt := range []struct {
		cgo  string
		want []string
	}{
		{"0", viaA},
		{"1", viaCg},
	} {
		t.Run("CGO_ENABLED="+tt.cgo, func(t *testing.T) {
			t.Setenv("CGO_ENABLED", tt.cgo)
			fx, stubs, extra := cgoFixture()
			g := resolveImports(t, fx, stubs, extra, false)
			if g.Packages == nil {
				t.Fatal("Graph.Packages is nil")
			}
			if g.Packages.CgoEnabled != tt.cgo {
				t.Errorf("CgoEnabled = %q, want %q", g.Packages.CgoEnabled, tt.cgo)
			}
			if got := g.Packages.ShortestImportPath([]string{vuln}); !slices.Equal(got, tt.want) {
				t.Errorf("ShortestImportPath = %v, want %v", got, tt.want)
			}
		})
	}
}

// stubGoEnvTarget replaces goEnvTarget for the test and counts its calls.
func stubGoEnvTarget(t *testing.T, f func() (goTarget, error)) *int {
	t.Helper()
	prev := goEnvTarget
	t.Cleanup(func() { goEnvTarget = prev })
	called := new(int)
	goEnvTarget = func(context.Context, string) (goTarget, error) {
		*called++
		return f()
	}
	return called
}

// TestResolvePackageGraphGoEnvFails checks the fallback: when go env cannot be read, the platform comes from the
// environment and the merged graph is used, so the shortest chain may run through the cgo-only file; the graph says it
// is merged and its MergedNote says why. The note is not in Graph.Notes: the runner adds it once a chain uses the graph.
func TestResolvePackageGraphGoEnvFails(t *testing.T) {
	host := hostTarget(t)
	t.Setenv("CGO_ENABLED", "0")
	called := stubGoEnvTarget(t, func() (goTarget, error) { return goTarget{}, errors.New("go env: no go command") })

	fx, stubs, extra := cgoFixture()
	g := resolveImports(t, fx, stubs, extra, false)
	if *called != 1 {
		t.Errorf("go env was read %d times, want once per Resolve", *called)
	}
	if g.Packages == nil {
		t.Fatal("Graph.Packages is nil, want the merged graph")
	}
	if g.Packages.Platform != host {
		t.Errorf("Platform = %q, want %q (the environment rule)", g.Packages.Platform, host)
	}
	if g.Packages.CgoEnabled != "" {
		t.Errorf("CgoEnabled = %q, want empty for the merged graph", g.Packages.CgoEnabled)
	}
	want := []string{"example.com/main/internal/cg", "example.com/b/vuln"}
	if got := g.Packages.ShortestImportPath([]string{"example.com/b/vuln"}); !slices.Equal(got, want) {
		t.Errorf("ShortestImportPath = %v, want %v (the merged graph)", got, want)
	}
	if n := g.Packages.MergedNote; !strings.Contains(n, "merged") || !strings.Contains(n, "no go command") {
		t.Errorf("MergedNote = %q, want one saying the chain graph is merged because go env failed", n)
	}
	if hasNote(g, "merged") {
		t.Errorf("Notes = %q, want no merged-graph note before a chain uses the graph", g.Notes)
	}
}

// TestResolvePackageGraphUnknownCgo checks that a CGO_ENABLED value other than 0 or 1 gives the merged graph and a
// MergedNote naming the value.
func TestResolvePackageGraphUnknownCgo(t *testing.T) {
	host := hostTarget(t)
	stubGoEnvTarget(t, func() (goTarget, error) { return goTarget{platform: host, cgo: "2"}, nil })

	fx, stubs, extra := cgoFixture()
	g := resolveImports(t, fx, stubs, extra, false)
	if g.Packages == nil || g.Packages.CgoEnabled != "" {
		t.Fatalf("Graph.Packages = %+v, want the merged graph", g.Packages)
	}
	if n := g.Packages.MergedNote; !strings.Contains(n, "merged") || !strings.Contains(n, `CGO_ENABLED="2"`) {
		t.Errorf("MergedNote = %q, want one naming CGO_ENABLED=\"2\"", n)
	}
}

// TestResolvePackageGraphNoNoteForOneListing checks that the graph of one CGO listing adds no note.
func TestResolvePackageGraphNoNoteForOneListing(t *testing.T) {
	hostTarget(t)
	t.Setenv("CGO_ENABLED", "0")
	fx, stubs, extra := cgoFixture()
	g := resolveImports(t, fx, stubs, extra, false)
	if g.Packages == nil || g.Packages.CgoEnabled != "0" {
		t.Fatalf("Graph.Packages = %+v, want the CGO_ENABLED=0 graph", g.Packages)
	}
	if hasNote(g, "merged") || g.Packages.MergedNote != "" {
		t.Errorf("Notes = %q, MergedNote = %q, want no merged-graph note", g.Notes, g.Packages.MergedNote)
	}
}

// hasNote reports whether one of g.Notes contains every part.
func hasNote(g *Graph, parts ...string) bool {
	for _, n := range g.Notes {
		all := true
		for _, p := range parts {
			all = all && strings.Contains(n, p)
		}
		if all {
			return true
		}
	}
	return false
}

func TestMergedGraphNote(t *testing.T) {
	merged := &PackageGraph{Platform: "linux/amd64"}
	for _, tt := range []struct {
		name   string
		pg     *PackageGraph
		cgo    string
		envErr error
		want   []string // parts of the note; nil for no note
	}{
		{"no graph", nil, "", errors.New("x"), nil},
		{"one listing", &PackageGraph{Platform: "linux/amd64", CgoEnabled: "0"}, "0", nil, nil},
		{"go env failed", merged, "", errors.New("go env: exit status 1"), []string{"linux/amd64", "could not be read", "exit status 1"}},
		{"unknown value", merged, "", nil, []string{"linux/amd64", `CGO_ENABLED=""`}},
		{"listing unusable", merged, "1", nil, []string{"linux/amd64", "CGO_ENABLED=1 listing failed or listed no package"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := mergedGraphNote(tt.pg, tt.cgo, tt.envErr)
			if tt.want == nil {
				if got != "" {
					t.Errorf("note = %q, want none", got)
				}
				return
			}
			for _, part := range append(tt.want, "merged", "a file the scan did not compile") {
				if !strings.Contains(got, part) {
					t.Errorf("note = %q, want it to contain %q", got, part)
				}
			}
		})
	}
}

// TestResolvePackageGraphGoEnvNotListedTarget checks that a target go env resolves outside the listed ones keeps no
// graph: no chain rather than another platform's.
func TestResolvePackageGraphGoEnvNotListedTarget(t *testing.T) {
	hostTarget(t)
	stubGoEnvTarget(t, func() (goTarget, error) { return goTarget{platform: "freebsd/amd64", cgo: "0"}, nil })
	fx, stubs, extra := cgoFixture()
	if g := resolveImports(t, fx, stubs, extra, false); g.Packages != nil {
		t.Errorf("Graph.Packages = %+v for an unlisted target, want nil", g.Packages)
	}
}

// TestResolvePackageGraphFollowsGoEnvPlatform checks that the chain graph is the listing of the platform the go
// command resolves, here from a `go env -w` setting (the GOENV file) with no GOOS in the environment, and not the
// platform of the running binary. govulncheck loads the packages through the go command, so it scans that platform.
func TestResolvePackageGraphFollowsGoEnvPlatform(t *testing.T) {
	host := hostTarget(t)
	other := "windows"
	if runtime.GOOS == "windows" {
		other = "linux"
	}
	const vuln = "example.com/b/vuln"
	fx, stubs, extra := cgoFixture()
	// internal/plat imports the vulnerable package only on the other GOOS.
	fx.files["cmd/x/main.go"] = "package main\n\n" + imp("example.com/a", "example.com/main/internal/cg", "example.com/main/internal/plat") + "\nfunc main() {}\n"
	fx.files["internal/plat/plat.go"] = "package plat\n"
	fx.files["internal/plat/plat_"+other+".go"] = "package plat\n\n" + imp(vuln)

	mainDir := writeFixture(t, fx, stubs) // sets GOENV=off; the GOENV file below replaces it
	for path, content := range extra {
		write(t, filepath.Join(filepath.Dir(mainDir), path), content)
	}
	goenv := filepath.Join(t.TempDir(), "goenv")
	write(t, goenv, "GOOS="+other+"\nCGO_ENABLED=0\n")
	t.Setenv("GOENV", goenv)
	// A non-empty variable in the environment overrides the GOENV file; an empty one falls through to it. GOOS and
	// CGO_ENABLED (often exported for go test -race) are cleared so that the file's values apply; GOARCH stays as
	// hostTarget set it, so the platform is the other GOOS on the test binary's architecture.
	t.Setenv("GOOS", "")
	t.Setenv("CGO_ENABLED", "")

	g, _, err := Resolve(context.Background(), filepath.Join(mainDir, "go.mod"), false)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	wantPlatform := other + "/" + strings.SplitN(host, "/", 2)[1]
	if g.Packages == nil || g.Packages.Platform != wantPlatform || g.Packages.CgoEnabled != "0" {
		t.Fatalf("Graph.Packages = %+v, want the CGO_ENABLED=0 graph of %s", g.Packages, wantPlatform)
	}
	want := []string{"example.com/main/internal/plat", vuln}
	if got := g.Packages.ShortestImportPath([]string{vuln}); !slices.Equal(got, want) {
		t.Errorf("ShortestImportPath = %v, want %v (through the %s-only file)", got, want, other)
	}
}

func TestReadGoEnvTarget(t *testing.T) {
	setGoEnv(t)
	t.Setenv("GOOS", "linux")
	t.Setenv("GOARCH", "arm64")
	dir := t.TempDir()
	for _, cgo := range []string{"0", "1"} {
		t.Setenv("CGO_ENABLED", cgo)
		got, err := readGoEnvTarget(context.Background(), dir)
		if err != nil || got != (goTarget{platform: "linux/arm64", cgo: cgo}) {
			t.Errorf("readGoEnvTarget with CGO_ENABLED=%s = %+v, %v", cgo, got, err)
		}
	}
	if _, err := readGoEnvTarget(context.Background(), filepath.Join(dir, "missing")); err == nil {
		t.Error("readGoEnvTarget in a missing directory returned no error")
	}
}

func TestListRunsGraph(t *testing.T) {
	var graphRuns []listRun
	for _, r := range listRuns("linux/arm64") {
		if r.graph {
			graphRuns = append(graphRuns, r)
		}
	}
	if len(graphRuns) != 2 {
		t.Fatalf("graph runs = %+v, want the CGO 0 and CGO 1 production runs of linux/arm64", graphRuns)
	}
	for _, r := range graphRuns {
		if r.goos != "linux" || r.goarch != "arm64" || r.test {
			t.Errorf("graph run %+v is not a production run of linux/arm64", r)
		}
	}
	if graphRuns[0].cgo == graphRuns[1].cgo {
		t.Errorf("graph runs %+v must differ in cgo", graphRuns)
	}
	if n := len(listRuns("linux/arm64")); n != len(listGOOS)*len(listGOARCH)*4 {
		t.Errorf("listRuns returned %d runs, want %d", n, len(listGOOS)*len(listGOARCH)*4)
	}
	for _, r := range listRuns("freebsd/amd64") {
		if r.graph {
			t.Errorf("unlisted target: run %+v asks for the package graph", r)
		}
	}
}

func TestScanTarget(t *testing.T) {
	t.Setenv("GOOS", "")
	t.Setenv("GOARCH", "")
	if got, want := scanTarget(), runtime.GOOS+"/"+runtime.GOARCH; got != want {
		t.Errorf("scanTarget() = %q, want %q", got, want)
	}
	t.Setenv("GOOS", "windows")
	t.Setenv("GOARCH", "arm64")
	if got := scanTarget(); got != "windows/arm64" {
		t.Errorf("scanTarget() = %q, want windows/arm64", got)
	}
	t.Setenv("GOARCH", "")
	if got, want := scanTarget(), "windows/"+runtime.GOARCH; got != want {
		t.Errorf("scanTarget() = %q, want %q", got, want)
	}
}

// TestListArgsGraphFields checks that only a run that feeds the package graph
// asks go list for Imports and DepOnly.
func TestListArgsGraphFields(t *testing.T) {
	jsonArg := func(args []string) string {
		for _, a := range args {
			if strings.HasPrefix(a, "-json=") {
				return strings.TrimPrefix(a, "-json=")
			}
		}
		t.Fatalf("no -json argument in %v", args)
		return ""
	}
	const base = "ImportPath,Standard,Module,Error,EmbedFiles"

	for _, readOnly := range []bool{false, true} {
		got := jsonArg(listArgs(listRun{goos: "linux", goarch: "amd64", graph: true}, readOnly))
		fields := strings.Split(got, ",")
		for _, f := range strings.Split(base+",Imports,DepOnly", ",") {
			if !slices.Contains(fields, f) {
				t.Errorf("graph run (readOnly=%v): fields %q miss %s", readOnly, got, f)
			}
		}
		for _, r := range []listRun{
			{goos: "linux", goarch: "amd64"},
			{goos: "linux", goarch: "amd64", cgo: true},
			{goos: "linux", goarch: "amd64", test: true},
			{goos: "darwin", goarch: "arm64"},
		} {
			if got := jsonArg(listArgs(r, readOnly)); got != base {
				t.Errorf("listArgs(%+v, %v) fields = %q, want exactly %q", r, readOnly, got, base)
			}
		}
	}

	// Across the real run list, only the target's production runs differ.
	for _, r := range listRuns("darwin/arm64") {
		got := jsonArg(listArgs(r, false))
		onTarget := r.goos == "darwin" && r.goarch == "arm64" && !r.test
		if onTarget != (got != base) {
			t.Errorf("run %+v: fields %q, graph fields expected = %v", r, got, onTarget)
		}
	}
}
