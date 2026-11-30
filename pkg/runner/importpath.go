package runner

import (
	"github.com/unidoc/unisupply/pkg/progress"
	"github.com/unidoc/unisupply/pkg/resolver"
	"github.com/unidoc/unisupply/pkg/scanner"
)

// fillImportPaths sets Vulnerability.ImportPath on every finding whose reachability is "imported": the shortest chain of
// imports from one of the project's packages to the nearest of the vulnerable packages govulncheck found imported for it.
// It changes the findings in place and returns the number of findings it gave a chain.
//
// The chain comes from the package graph of one platform, so it is set only when that platform is the one the scan ran
// on (platform, from ScanInfo): with no graph, no platform, or another platform, nothing is set, because the graph is
// then not the one govulncheck analysed. A finding whose final reachability is "called" is left alone even when it
// recorded imported packages (an advisory with one package imported and another called).
func fillImportPaths(vulns map[string][]scanner.Vulnerability, pg *resolver.PackageGraph, platform string) int {
	if pg == nil || platform == "" || pg.Platform != platform {
		return 0
	}
	n := 0
	for _, list := range vulns {
		for i := range list {
			v := &list[i]
			if v.Reachability == "imported" && len(v.ImportedPackages) > 0 {
				v.ImportPath = pg.ShortestImportPath(v.ImportedPackages)
				if len(v.ImportPath) > 0 {
					n++
				}
			}
		}
	}
	return n
}

// addImportPaths fills the import chains of vulns (fillImportPaths) and, when at least one finding got a chain from a
// merged chain graph, adds the graph's MergedNote to graph.Notes and to the progress output. The note is added here,
// after the scan, rather than by the resolver, so a scan that names no chain (no imported finding, or a scan platform
// the graph is not for) does not say where chains come from. graph.Notes is stored with the analysis, so a later
// re-grade keeps the note.
func addImportPaths(rep progress.Reporter, graph *resolver.Graph, vulns map[string][]scanner.Vulnerability, platform string) {
	if fillImportPaths(vulns, graph.Packages, platform) == 0 || graph.Packages.MergedNote == "" {
		return
	}
	graph.Notes = append(graph.Notes, graph.Packages.MergedNote)
	rep.Step("%s", graph.Packages.MergedNote)
}
