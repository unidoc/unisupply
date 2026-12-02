package runner

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/unidoc/unisupply/pkg/facts"
	"github.com/unidoc/unisupply/pkg/offline"
	"github.com/unidoc/unisupply/pkg/parser"
	"github.com/unidoc/unisupply/pkg/resolver"
	"github.com/unidoc/unisupply/pkg/scanner"
)

const lookupDep = "github.com/example/dep"

// advisoryHosts stands in for the advisory sources of a grade: OSV answers from records (an ID that is not there is a 404, an
// ID in down a 503), CISA's catalog lists kev, FIRST gives every CVE asked an EPSS of 0.25, and GitHub answers the token
// probe. Any other request fails. No test may make OSV leave a CVE unanswered: the enricher would then wait on NVD's pacing.
type advisoryHosts struct {
	mu   sync.Mutex
	osv  map[string]int
	epss []string // the CVEs FIRST was asked for

	// set before the grade: kevDown makes CISA answer 503; delay holds OSV's answer for an ID (or until the request is
	// cancelled); cacheDir, when set, is the one cache every grade of the test shares.
	kevDown  bool
	delay    map[string]time.Duration
	cacheDir string
}

func (h *advisoryHosts) asked(id string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.osv[id]
}

func (h *advisoryHosts) total() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, c := range h.osv {
		n += c
	}
	return n
}

// stubAdvisorySources installs advisoryHosts as the network and gives every grade an enricher and catalog client with a cache
// of its own, so that only the facts store can spare a request.
func stubAdvisorySources(t *testing.T, records map[string]string, down []string, kev ...string) *advisoryHosts {
	t.Helper()
	h := &advisoryHosts{osv: map[string]int{}}
	prevStart := lookupStart
	t.Cleanup(func() { lookupStart = prevStart })
	lookupStart = func() int { return 0 }
	prevT := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = prevT })
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		reply := func(code int, body string) (*http.Response, error) {
			return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header), Request: r}, nil
		}
		switch r.URL.Host {
		case "api.github.com":
			if r.URL.Path == "/rate_limit" {
				return reply(http.StatusOK, `{}`)
			}
		case "api.osv.dev":
			id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
			h.mu.Lock()
			h.osv[id]++
			d := h.delay[id]
			h.mu.Unlock()
			if d > 0 {
				select {
				case <-time.After(d):
				case <-r.Context().Done():
					return nil, r.Context().Err()
				}
			}
			if slices.Contains(down, id) {
				return reply(http.StatusServiceUnavailable, "")
			}
			if body, ok := records[id]; ok {
				return reply(http.StatusOK, body)
			}
			return reply(http.StatusNotFound, `{"code":5,"message":"Bug not found"}`)
		case "www.cisa.gov":
			if h.kevDown {
				return reply(http.StatusServiceUnavailable, "")
			}
			var entries []string
			for _, c := range kev {
				entries = append(entries, fmt.Sprintf(`{"cveID":%q,"dateAdded":"2025-12-01"}`, c))
			}
			return reply(http.StatusOK, `{"catalogVersion":"t","vulnerabilities":[`+strings.Join(entries, ",")+`]}`)
		case "api.first.org":
			var data []string
			cves := strings.Split(r.URL.Query().Get("cve"), ",")
			h.mu.Lock()
			h.epss = append(h.epss, cves...)
			h.mu.Unlock()
			for _, c := range cves {
				data = append(data, fmt.Sprintf(`{"cve":%q,"epss":"0.25","percentile":"0.5","date":"2026-01-01"}`, c))
			}
			return reply(http.StatusOK, `{"data":[`+strings.Join(data, ",")+`]}`)
		}
		return nil, fmt.Errorf("no network in this test: %s", r.URL)
	})
	prevS := newAdvisorySources
	t.Cleanup(func() { newAdvisorySources = prevS })
	newAdvisorySources = func(token, key string) (*scanner.VulnEnricher, *scanner.ThreatIntelClient) {
		dir := h.cacheDir
		if dir == "" {
			dir = t.TempDir()
		}
		return scanner.NewVulnEnricher(scanner.VulnEnricherOptions{GitHubToken: token, NVDAPIKey: key, CacheDir: dir}),
			scanner.NewThreatIntelClient(scanner.ThreatIntelOptions{CacheDir: dir})
	}
	return h
}

// osvRecord is OSV's record of id with a severity ("" for none) and aliases.
func osvRecord(id, severity string, aliases ...string) string {
	q := make([]string, len(aliases))
	for i, a := range aliases {
		q[i] = fmt.Sprintf("%q", a)
	}
	ds := ""
	if severity != "" {
		ds = fmt.Sprintf(`,"database_specific":{"severity":%q}`, severity)
	}
	return fmt.Sprintf(`{"id":%q,"aliases":[%s],"published":"2025-11-01T00:00:00Z"%s}`, id, strings.Join(q, ","), ds)
}

// lookupAnalysis is a stored analysis made by hand: one public dependency with the given findings, of schema version 1 (made
// with the lookups) or 2 (made without them).
func lookupAnalysis(schema int, analysed time.Time, vulns ...scanner.Vulnerability) *Analysis {
	an := &Analysis{
		SchemaVersion: schema, AnalysedAt: analysed,
		GoMod: &parser.GoMod{ModulePath: "github.com/example/app", GoVersion: "1.25"},
		Graph: &resolver.Graph{Root: "github.com/example/app", Dependencies: map[string]*resolver.Dependency{
			lookupDep: {Module: parser.Module{Path: lookupDep, Version: "v1.0.0"}, Direct: true, UsedBy: []string{"github.com/example/app"}},
		}},
		Integrity: &scanner.IntegrityReport{}, VulnScan: VulnScanOutcome{Scanned: true},
		Vulns: map[string][]scanner.Vulnerability{lookupDep: vulns},
	}
	if schema == AnalysisSchemaVersionSkippedLookups {
		an.AdvisoryLookups = AdvisoryLookupsSkipped
	}
	return an
}

// lookupStore is a memory store that has the dependency's status, so the grade looks up nothing but advisories.
func lookupStore(t *testing.T) *facts.Memory {
	t.Helper()
	m := facts.NewMemory()
	_ = m.PutModule(context.Background(), &facts.Module{Path: lookupDep, Version: "v1.0.0", FetchedAt: gradeDate,
		Info: scanner.MaintenanceInfo{ArchivedCheck: scanner.ArchivedChecked, LastRelease: gradeDate.AddDate(0, -2, 0), LatestVersion: "v1.0.0"}})
	return m
}

// gradedVuln is the finding with the given ID as the grade saw it.
func gradedVuln(t *testing.T, res *Result, id string) scanner.Vulnerability {
	t.Helper()
	for _, d := range res.ProjectScore.Dependencies {
		for _, v := range d.Vulns {
			if v.ID == id {
				return v
			}
		}
	}
	t.Fatalf("no finding %s", id)
	return scanner.Vulnerability{}
}

// unknownInGrade is true when the grade has the advisory's severity as unknown: Pending on it.
func unknownInGrade(res *Result, id string) bool {
	p := res.Grade.Pending
	return p != nil && p.Check == "severity_lookup" && strings.Contains(p.Reason, id)
}

func failedLookup(id string) scanner.Vulnerability {
	return scanner.Vulnerability{ID: id, Severity: "UNKNOWN", SeveritySource: "none", Reachability: "called", EnrichmentAttempted: true, EnrichmentFailed: true}
}

// Grade reads an analysis made with the lookups (version 1) and one made without them (version 2), and refuses any other.
func TestGrade_ReadsSchemaVersions1And2(t *testing.T) {
	stubAdvisorySources(t, nil, nil)
	for _, v := range []int{AnalysisSchemaVersion, AnalysisSchemaVersionSkippedLookups} {
		if _, err := Grade(context.Background(), lookupAnalysis(v, gradeDate), lookupStore(t), gradeDate, Options{Timeout: time.Second}); err != nil {
			t.Errorf("schema %d: %v", v, err)
		}
	}
	_, err := Grade(context.Background(), lookupAnalysis(3, gradeDate), nil, gradeDate, Options{})
	if err == nil || !strings.Contains(err.Error(), "schema version 3") || !strings.Contains(err.Error(), "reads 1 and 2") {
		t.Errorf("err = %v", err)
	}
}

// Which value a finding gets, one case a row of the table in docs/grading.md: the analysis's, a fresh fact's, or the grade's
// own lookup's (OSV says LOW).
func TestGrade_AdvisoryLookupTable(t *testing.T) {
	const id = "GO-2025-0001"
	known := scanner.Vulnerability{ID: id, Severity: "HIGH", SeveritySource: "osv", Reachability: "called", EnrichmentAttempted: true}
	newer, older := gradeDate, gradeDate.Add(-2*time.Hour) // the analysis is made an hour before the grade's date
	cases := []struct {
		name     string
		schema   int
		finding  scanner.Vulnerability
		factAt   time.Time // zero: no fact
		again    bool
		want     string
		lookedUp bool
	}{
		{"v1 known, newer fact", 1, known, newer, true, "CRITICAL", false},
		{"v1 known, older fact", 1, known, older, true, "HIGH", false},
		{"v1 known, no fact", 1, known, time.Time{}, true, "HIGH", false},
		{"v1 failed, newer fact", 1, failedLookup(id), newer, true, "CRITICAL", false},
		{"v1 failed, older fact", 1, failedLookup(id), older, true, "LOW", true},
		{"v1 failed, no fact", 1, failedLookup(id), time.Time{}, true, "LOW", true},
		{"v1 failed, no fact, without the option", 1, failedLookup(id), time.Time{}, false, "UNKNOWN", false},
		{"v2, newer fact", 2, scanner.Vulnerability{ID: id, Reachability: "called"}, newer, false, "CRITICAL", false},
		{"v2, older fact", 2, scanner.Vulnerability{ID: id, Reachability: "called"}, older, false, "CRITICAL", false},
		{"v2, no fact", 2, scanner.Vulnerability{ID: id, Reachability: "called"}, time.Time{}, false, "LOW", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := stubAdvisorySources(t, map[string]string{id: osvRecord(id, "LOW")}, nil)
			store := lookupStore(t)
			if !c.factAt.IsZero() {
				_ = store.PutAdvisory(context.Background(), &facts.Advisory{ID: id, Severity: "CRITICAL", SeveritySource: "nvd", KEVChecked: true, FetchedAt: c.factAt})
			}
			an := lookupAnalysis(c.schema, gradeDate.Add(-time.Hour), c.finding)
			res, err := Grade(context.Background(), an, store, gradeDate, Options{Timeout: time.Second, GradeAdvisoryLookups: c.again})
			if err != nil {
				t.Fatal(err)
			}
			if got := gradedVuln(t, res, id).Severity; got != c.want {
				t.Errorf("severity = %q, want %q", got, c.want)
			}
			if got := h.asked(id) > 0; got != c.lookedUp {
				t.Errorf("looked up = %v, want %v", got, c.lookedUp)
			}
			if c.lookedUp {
				a, ok, _ := store.GetAdvisory(context.Background(), id)
				if !ok || a.Severity != "LOW" || a.SeveritySource != "osv" || !a.FetchedAt.After(gradeDate) {
					t.Errorf("stored = %+v (an answer is stored, stamped with the wall clock)", a)
				}
			}
		})
	}
}

// What is stored under an ID comes from OSV's record of it, not from the analysis: a foreign alias in the analysis changes
// neither the stored aliases nor the known-exploited status. The catalog's staleness is the grade's own load, not the analysis's.
func TestGrade_LookupAliasesComeFromOSV(t *testing.T) {
	const id = "GO-2025-0002"
	stubAdvisorySources(t, map[string]string{id: osvRecord(id, "HIGH", "CVE-2025-1111")}, nil, "CVE-2099-9999")
	store := lookupStore(t)
	stale := gradeDate.AddDate(0, 0, -10)
	an := lookupAnalysis(2, gradeDate, scanner.Vulnerability{ID: id, Aliases: []string{"CVE-2099-9999"}, Reachability: "called"})
	an.Scan = &scanner.ScanInfo{Platform: "linux/amd64", KEVStaleSince: &stale}

	res, err := Grade(context.Background(), an, store, gradeDate, Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	a, ok, _ := store.GetAdvisory(context.Background(), id)
	if !ok || !slices.Equal(a.Aliases, []string{"CVE-2025-1111"}) || !a.KEVChecked || a.InKEV {
		t.Errorf("stored = %+v, want OSV's alias and checked, not listed", a)
	}
	v := gradedVuln(t, res, id)
	if v.Severity != "HIGH" || !v.KEVChecked || v.InKEV || v.EPSSScore == nil || *v.EPSSScore != 0.25 {
		t.Errorf("finding = %+v", v)
	}
	if !res.KEVStaleSince.IsZero() {
		t.Errorf("KEV stale since %v: the grade loaded a fresh catalog", res.KEVStaleSince)
	}
}

// A 404 on the advisory's own OSV record is a failed lookup: not stored, and the finding's severity is unknown. A record with
// no severity, for an advisory with no CVE, is an answer: unscored, stored, and not looked up again while the fact is fresh. A
// malformed ID makes no request and is not stored.
func TestGrade_OSV404FailsUnscoredIsStoredMalformedIsNotAsked(t *testing.T) {
	h := stubAdvisorySources(t, map[string]string{"GO-2025-0405": osvRecord("GO-2025-0405", "")}, nil)
	store := &spyStore{Store: lookupStore(t)}
	an := lookupAnalysis(2, gradeDate,
		scanner.Vulnerability{ID: "GO-2025-0404", Reachability: "called"},
		scanner.Vulnerability{ID: "GO-2025-0405", Reachability: "imported"},
		scanner.Vulnerability{ID: "GO-2025 bad", Reachability: "required"})

	res, err := Grade(context.Background(), an, store, gradeDate, Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if v := gradedVuln(t, res, "GO-2025-0404"); !v.EnrichmentFailed || !unknownInGrade(res, "GO-2025-0404") {
		t.Errorf("404 finding = %+v, pending %+v", v, res.Grade.Pending)
	}
	if a, ok, _ := store.GetAdvisory(context.Background(), "GO-2025-0404"); ok {
		t.Errorf("a 404 was stored: %+v", a)
	}
	if v := gradedVuln(t, res, "GO-2025-0405"); v.SeveritySource != "unscored" || v.EnrichmentFailed {
		t.Errorf("unscored finding = %+v", v)
	}
	if a, ok, _ := store.GetAdvisory(context.Background(), "GO-2025-0405"); !ok || a.SeveritySource != "unscored" || a.Severity != "" {
		t.Errorf("stored = %+v", a)
	}
	if v := gradedVuln(t, res, "GO-2025 bad"); !v.EnrichmentFailed {
		t.Errorf("malformed = %+v", v)
	}
	if slices.Contains(store.keys, "GetAdvisory GO-2025 bad") || slices.Contains(store.keys, "PutAdvisory GO-2025 bad") || h.asked("GO-2025 bad") != 0 {
		t.Errorf("the malformed ID reached the store or OSV: %v", store.keys)
	}

	if _, err := Grade(context.Background(), an, store, gradeDate, Options{Timeout: time.Second}); err != nil {
		t.Fatal(err)
	}
	if n := h.asked("GO-2025-0405"); n != 1 {
		t.Errorf("OSV asked %d times for an unscored advisory with a fresh fact, want once", n)
	}
}

// With MaxAdvisoryLookups 2 and three advisories, two are looked up and stored and the third is unknown (here the letter
// depends on it: Pending), and is not stored. A second grade with the same cap takes the first two from the store, which uses
// no slot, and looks up only the third.
func TestGrade_MaxAdvisoryLookups(t *testing.T) {
	h := stubAdvisorySources(t, map[string]string{
		"GO-2025-0001": osvRecord("GO-2025-0001", "LOW"),
		"GO-2025-0002": osvRecord("GO-2025-0002", "LOW"),
		"GO-2025-0003": osvRecord("GO-2025-0003", "LOW"),
	}, nil)
	store := lookupStore(t)
	an := lookupAnalysis(2, gradeDate,
		scanner.Vulnerability{ID: "GO-2025-0001", Reachability: "called"},
		scanner.Vulnerability{ID: "GO-2025-0002", Reachability: "called"},
		scanner.Vulnerability{ID: "GO-2025-0003", Reachability: "called"})
	opts := Options{Timeout: time.Second, MaxAdvisoryLookups: 2}

	res, err := Grade(context.Background(), an, store, gradeDate, opts)
	if err != nil {
		t.Fatal(err)
	}
	if h.asked("GO-2025-0001") != 1 || h.asked("GO-2025-0002") != 1 || h.asked("GO-2025-0003") != 0 {
		t.Errorf("requests = %v", h.osv)
	}
	if v := gradedVuln(t, res, "GO-2025-0003"); !v.EnrichmentFailed {
		t.Errorf("the advisory past the cap = %+v, want a failed lookup", v)
	}
	if _, ok, _ := store.GetAdvisory(context.Background(), "GO-2025-0003"); ok {
		t.Error("an advisory past the cap was stored")
	}
	if res.Grade.Pending == nil || res.Grade.Pending.Check != "severity_lookup" || !strings.Contains(res.Grade.Pending.Reason, "GO-2025-0003") {
		t.Errorf("pending = %+v", res.Grade.Pending)
	}

	res, err = Grade(context.Background(), an, store, gradeDate, opts)
	if err != nil {
		t.Fatal(err)
	}
	if h.asked("GO-2025-0001") != 1 || h.asked("GO-2025-0002") != 1 || h.asked("GO-2025-0003") != 1 {
		t.Errorf("second grade: requests = %v, want only the third", h.osv)
	}
	if res.Grade.Pending != nil || res.Grade.Letter == "" {
		t.Errorf("second grade: %+v", res.Grade.Pending)
	}
}

// An analysis with more advisories than the cap converges: with five advisories and MaxAdvisoryLookups 2, each grade asks
// only for advisories the store does not have yet, and after three grades all five are known.
func TestGrade_MaxAdvisoryLookupsConverges(t *testing.T) {
	records := map[string]string{}
	var vulns []scanner.Vulnerability
	for i := 1; i <= 5; i++ {
		id := fmt.Sprintf("GO-2025-01%02d", i)
		records[id] = osvRecord(id, "LOW")
		vulns = append(vulns, scanner.Vulnerability{ID: id, Reachability: "imported"})
	}
	h := stubAdvisorySources(t, records, nil)
	store := lookupStore(t)
	an := lookupAnalysis(2, gradeDate, vulns...)
	opts := Options{Timeout: time.Second, MaxAdvisoryLookups: 2}
	for grade, want := range []int{2, 4, 5} {
		res, err := Grade(context.Background(), an, store, gradeDate, opts)
		if err != nil {
			t.Fatal(err)
		}
		known := 0
		for id := range records {
			if h.asked(id) > 1 {
				t.Errorf("grade %d asked again for %s", grade+1, id)
			}
			if !gradedVuln(t, res, id).EnrichmentFailed {
				known++
			}
		}
		if known != want || h.total() != want {
			t.Errorf("grade %d: %d known after %d requests, want %d", grade+1, known, h.total(), want)
		}
	}
}

// Without a store (or one that keeps nothing) the enricher's cache carries the answers: an answer from it made no request and
// takes no slot, so the same five advisories converge in three grades too.
func TestGrade_MaxAdvisoryLookupsConvergesWithoutAStore(t *testing.T) {
	records := map[string]string{}
	var vulns []scanner.Vulnerability
	for i := 1; i <= 5; i++ {
		id := fmt.Sprintf("GO-2025-02%02d", i)
		records[id] = osvRecord(id, "LOW")
		vulns = append(vulns, scanner.Vulnerability{ID: id, Reachability: "imported"})
	}
	h := stubAdvisorySources(t, records, nil)
	h.cacheDir = t.TempDir()
	an := lookupAnalysis(2, gradeDate, vulns...)
	for grade, want := range []int{2, 4, 5} {
		res, err := Grade(context.Background(), an, nil, gradeDate, Options{Timeout: time.Second, MaxAdvisoryLookups: 2})
		if err != nil {
			t.Fatal(err)
		}
		known := 0
		for id := range records {
			if h.asked(id) > 1 {
				t.Errorf("grade %d asked again for %s", grade+1, id)
			}
			if !gradedVuln(t, res, id).EnrichmentFailed {
				known++
			}
		}
		if known != want || h.total() != want {
			t.Errorf("grade %d: %d known after %d requests, want %d", grade+1, known, h.total(), want)
		}
	}
}

// EPSS, which the grade does not read, is asked for at most the first MaxAdvisoryLookups CVEs.
func TestGrade_EPSSIsCapped(t *testing.T) {
	h := stubAdvisorySources(t, map[string]string{
		"GO-2025-0031": osvRecord("GO-2025-0031", "LOW", "CVE-2025-0031"),
		"GO-2025-0032": osvRecord("GO-2025-0032", "LOW", "CVE-2025-0032"),
	}, nil)
	store := lookupStore(t)
	_ = store.PutAdvisory(context.Background(), &facts.Advisory{ID: "GO-2025-0033", Aliases: []string{"CVE-2025-0033"}, Severity: "LOW",
		SeveritySource: "osv", KEVChecked: true, FetchedAt: gradeDate})
	an := lookupAnalysis(2, gradeDate,
		scanner.Vulnerability{ID: "GO-2025-0031", Reachability: "imported"},
		scanner.Vulnerability{ID: "GO-2025-0032", Reachability: "imported"},
		scanner.Vulnerability{ID: "GO-2025-0033", Reachability: "imported"})
	if _, err := Grade(context.Background(), an, store, gradeDate, Options{Timeout: time.Second, MaxAdvisoryLookups: 2}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(h.epss, []string{"CVE-2025-0031", "CVE-2025-0032"}) {
		t.Errorf("EPSS asked for %v, want the first two CVEs", h.epss)
	}
}

// A finding of a version 2 analysis that arrives with a severity is looked up, and the analysis's severity is not used, with or
// without a facts store. Offline nothing is asked and the severity is unknown.
func TestGrade_SkippedAnalysisIsAlwaysLookedUp(t *testing.T) {
	const id = "GO-2025-0005"
	h := stubAdvisorySources(t, map[string]string{id: osvRecord(id, "LOW")}, nil)
	an := lookupAnalysis(2, gradeDate, scanner.Vulnerability{ID: id, Severity: "CRITICAL", SeveritySource: "osv", Reachability: "called", KEVChecked: true, InKEV: true})
	res, err := Grade(context.Background(), an, nil, gradeDate, Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if v := gradedVuln(t, res, id); v.Severity != "LOW" || v.InKEV || h.asked(id) != 1 {
		t.Errorf("finding = %+v after %d requests", v, h.asked(id))
	}

	offline.Enable()
	t.Cleanup(offline.Disable)
	res, err = Grade(context.Background(), an, nil, gradeDate, Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if v := gradedVuln(t, res, id); !v.EnrichmentFailed || v.Severity != "UNKNOWN" || h.asked(id) != 1 {
		t.Errorf("offline: finding = %+v after %d requests", v, h.asked(id))
	}
	// offline, a fresh fact still answers: only the request is skipped
	store := lookupStore(t)
	_ = store.PutAdvisory(context.Background(), &facts.Advisory{ID: id, Severity: "HIGH", SeveritySource: "osv", FetchedAt: gradeDate})
	res, err = Grade(context.Background(), an, store, gradeDate, Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if v := gradedVuln(t, res, id); v.Severity != "HIGH" || v.EnrichmentFailed || h.asked(id) != 1 {
		t.Errorf("offline with a fact: finding = %+v after %d requests", v, h.asked(id))
	}
}

// An analysis whose analysed_at is a day ahead of the grading host's clock still gets the looked-up severity: the stage sets it
// from its own answer, not through the "newer than the analysis" rule.
func TestGrade_AnalysisAheadOfTheClockGetsTheLookedUpSeverity(t *testing.T) {
	const id = "GO-2025-0006"
	stubAdvisorySources(t, map[string]string{id: osvRecord(id, "HIGH")}, nil)
	store := lookupStore(t)
	an := lookupAnalysis(1, time.Now().Add(24*time.Hour), failedLookup(id))
	res, err := Grade(context.Background(), an, store, gradeDate, Options{Timeout: time.Second, GradeAdvisoryLookups: true})
	if err != nil {
		t.Fatal(err)
	}
	if v := gradedVuln(t, res, id); v.Severity != "HIGH" || v.EnrichmentFailed {
		t.Errorf("finding = %+v", v)
	}
}

// A finding of a private module in a version 2 analysis is in no request, and its severity is never the analysis's: it is a
// failed lookup (Pending when it could change the letter, else listed).
func TestGrade_SkippedAnalysisPrivateFindingIsUnknown(t *testing.T) {
	t.Setenv("GOPRIVATE", "")
	t.Setenv("GONOPROXY", "")
	h := stubAdvisorySources(t, nil, nil)
	const secret = "acme.example/secret"
	an := lookupAnalysis(2, gradeDate)
	an.Graph.Dependencies[secret] = &resolver.Dependency{Module: parser.Module{Path: secret, Version: "v1.0.0"}, Direct: true, UsedBy: []string{"github.com/example/app"}}
	an.Vulns[secret] = []scanner.Vulnerability{{ID: "GO-2025-0013", Severity: "LOW", SeveritySource: "osv", Reachability: "imported"}}
	res, err := Grade(context.Background(), an, lookupStore(t), gradeDate, Options{Timeout: time.Second, PrivatePatterns: []string{"acme.example"}})
	if err != nil {
		t.Fatal(err)
	}
	if v := gradedVuln(t, res, "GO-2025-0013"); !v.EnrichmentFailed || v.Severity != "UNKNOWN" || h.total() != 0 {
		t.Errorf("private finding = %+v after %d requests", v, h.total())
	}
}

// A failed lookup takes no cap slot when no request was made: a failure already in the enricher's cache, and a malformed ID.
// Advisories that keep failing, which sort first, cannot starve the others.
func TestGrade_CachedFailuresAndMalformedIDsTakeNoSlot(t *testing.T) {
	h := stubAdvisorySources(t, map[string]string{"GO-2025-0003": osvRecord("GO-2025-0003", "LOW")}, []string{"GO-2025-0001", "GO-2025-0002"})
	h.cacheDir = t.TempDir()
	first := lookupAnalysis(2, gradeDate,
		scanner.Vulnerability{ID: "GO-2025-0001", Reachability: "imported"},
		scanner.Vulnerability{ID: "GO-2025-0002", Reachability: "imported"})
	if _, err := Grade(context.Background(), first, nil, gradeDate, Options{Timeout: time.Second}); err != nil {
		t.Fatal(err)
	}
	an := lookupAnalysis(2, gradeDate,
		scanner.Vulnerability{ID: "GO-2025 bad", Reachability: "imported"},
		scanner.Vulnerability{ID: "GO-2025-0001", Reachability: "imported"},
		scanner.Vulnerability{ID: "GO-2025-0002", Reachability: "imported"},
		scanner.Vulnerability{ID: "GO-2025-0003", Reachability: "imported"})
	res, err := Grade(context.Background(), an, nil, gradeDate, Options{Timeout: time.Second, MaxAdvisoryLookups: 1})
	if err != nil {
		t.Fatal(err)
	}
	if h.asked("GO-2025-0001") != 1 || h.asked("GO-2025-0002") != 1 || h.asked("GO-2025-0003") != 1 {
		t.Errorf("requests = %v, want the cached failures not asked again and the third asked", h.osv)
	}
	if v := gradedVuln(t, res, "GO-2025-0003"); v.Severity != "LOW" {
		t.Errorf("the third = %+v, want looked up within a cap of 1", v)
	}
	if v := gradedVuln(t, res, "GO-2025-0001"); !v.EnrichmentFailed {
		t.Errorf("a cached failure = %+v", v)
	}
}

// For a version 2 analysis the finding's aliases are OSV's (or the fact's), not the analysis's: a CVE alias the analysis adds
// does not make its known-exploited status count as unchecked, and one it drops still does, when the catalog cannot be read.
func TestGrade_SkippedAnalysisAliasesDecideTheKEVCheck(t *testing.T) {
	h := stubAdvisorySources(t, map[string]string{
		"GO-2025-0015": osvRecord("GO-2025-0015", "LOW"),
		"GO-2025-0016": osvRecord("GO-2025-0016", "LOW", "CVE-2025-0016"),
	}, nil)
	h.kevDown = true

	added := lookupAnalysis(2, gradeDate, scanner.Vulnerability{ID: "GO-2025-0015", Aliases: []string{"CVE-2099-0001"}, Reachability: "called"})
	res, err := Grade(context.Background(), added, lookupStore(t), gradeDate, Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if res.Grade.Pending != nil || res.Grade.Letter == "" || len(gradedVuln(t, res, "GO-2025-0015").Aliases) != 0 {
		t.Errorf("an alias the analysis added: pending %+v, finding %+v", res.Grade.Pending, gradedVuln(t, res, "GO-2025-0015"))
	}

	dropped := lookupAnalysis(2, gradeDate, scanner.Vulnerability{ID: "GO-2025-0016", Reachability: "called"})
	res, err = Grade(context.Background(), dropped, lookupStore(t), gradeDate, Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if res.Grade.Pending == nil || res.Grade.Pending.Check != "known_exploited" {
		t.Errorf("an alias the analysis dropped: pending %+v, finding %+v", res.Grade.Pending, gradedVuln(t, res, "GO-2025-0016"))
	}
}

// A version 2 finding takes its known-exploited status, and its aliases, from a fresh fact without a lookup.
func TestGrade_SkippedAnalysisKEVFromAFact(t *testing.T) {
	const id = "GO-2025-0017"
	h := stubAdvisorySources(t, nil, nil)
	store := lookupStore(t)
	_ = store.PutAdvisory(context.Background(), &facts.Advisory{ID: id, Aliases: []string{"CVE-2025-0017"}, Severity: "MEDIUM", SeveritySource: "osv",
		KEVChecked: true, InKEV: true, KEVDateAdded: "2025-12-01", FetchedAt: gradeDate})
	an := lookupAnalysis(2, gradeDate, scanner.Vulnerability{ID: id, Reachability: "called"})
	res, err := Grade(context.Background(), an, store, gradeDate, Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	v := gradedVuln(t, res, id)
	if !v.InKEV || !v.KEVChecked || v.Severity != "MEDIUM" || !slices.Equal(v.Aliases, []string{"CVE-2025-0017"}) || h.asked(id) != 0 {
		t.Errorf("finding = %+v after %d requests", v, h.asked(id))
	}
	if res.Grade.Letter != "F" {
		t.Errorf("a called known-exploited finding is F: %q %+v", res.Grade.Letter, res.Grade.Pending)
	}

	// a fact whose KEV status could not be checked (a catalog outage) but that names the CVE: the catalog answers, no lookup
	// It takes no slot: with a cap of 1, the next advisory, which needs a lookup, still gets it. The fact is not stamped again.
	const unchecked, next = "GO-2025-0018", "GO-2025-0019"
	h2 := stubAdvisorySources(t, map[string]string{next: osvRecord(next, "LOW")}, nil, "CVE-2025-0018")
	_ = store.PutAdvisory(context.Background(), &facts.Advisory{ID: unchecked, Aliases: []string{"CVE-2025-0018"}, Severity: "LOW",
		SeveritySource: "osv", FetchedAt: gradeDate})
	two := lookupAnalysis(2, gradeDate, scanner.Vulnerability{ID: unchecked, Reachability: "imported"}, scanner.Vulnerability{ID: next, Reachability: "imported"})
	res, err = Grade(context.Background(), two, store, gradeDate, Options{Timeout: time.Second, MaxAdvisoryLookups: 1})
	if err != nil {
		t.Fatal(err)
	}
	if v := gradedVuln(t, res, unchecked); !v.KEVChecked || !v.InKEV || v.Severity != "LOW" || h2.asked(unchecked) != 0 {
		t.Errorf("KEV by the fact's CVE: finding = %+v after %d requests", v, h2.asked(unchecked))
	}
	if v := gradedVuln(t, res, next); v.Severity != "LOW" || h2.asked(next) != 1 {
		t.Errorf("the advisory that needed the slot = %+v after %d requests", v, h2.asked(next))
	}
	if a, _, _ := store.GetAdvisory(context.Background(), unchecked); !a.FetchedAt.Equal(gradeDate) || a.KEVChecked {
		t.Errorf("the fact was written again: %+v", a)
	}
}

// For a version 2 analysis the catalog's staleness is that of the grade's own load, in the zero-dependency branch (the standard
// library graded) and in the main one; the analysis's own date is not used.
func TestGrade_SkippedAnalysisKEVStalenessIsTheGrades(t *testing.T) {
	h := stubAdvisorySources(t, map[string]string{"GO-2025-0020": osvRecord("GO-2025-0020", "HIGH", "CVE-2025-0020")}, nil)
	h.cacheDir, h.kevDown = t.TempDir(), true
	fetched := time.Now().Add(-5 * 24 * time.Hour).UTC().Truncate(time.Second)
	cat := fmt.Sprintf(`{"version":1,"fetched_at":%q,"entries":{"CVE-2025-0020":{"cveID":"CVE-2025-0020","dateAdded":"2025-12-01"}}}`, fetched.Format(time.RFC3339))
	if err := os.MkdirAll(filepath.Join(h.cacheDir, "kev"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.cacheDir, "kev", "catalog.json"), []byte(cat), 0o600); err != nil {
		t.Fatal(err)
	}
	theirs := gradeDate.AddDate(0, 0, -20)

	stdlibOnly := lookupAnalysis(2, gradeDate)
	stdlibOnly.Graph.Dependencies = map[string]*resolver.Dependency{}
	stdlibOnly.Vulns = map[string][]scanner.Vulnerability{"stdlib": {{ID: "GO-2025-0020", Reachability: "called", FixedVersion: "go1.26.9"}}}
	stdlibOnly.Scan = &scanner.ScanInfo{Platform: "linux/amd64", KEVStaleSince: &theirs}
	res, err := Grade(context.Background(), stdlibOnly, nil, gradeDate, Options{Timeout: time.Second, GradeStdlib: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.StdlibVulns) != 1 || res.StdlibVulns[0].Severity != "HIGH" || !res.StdlibVulns[0].InKEV || res.StdlibVulns[0].KEVCatalogStaleSince == nil {
		t.Errorf("stdlib finding = %+v", res.StdlibVulns)
	}
	if !res.KEVStaleSince.Equal(fetched) {
		t.Errorf("zero-dependency KEVStaleSince = %v, want the grade's own copy from %v", res.KEVStaleSince, fetched)
	}
	// the grade itself says the copy's date, not the analysis's
	notes := strings.Join(res.Grade.Notes, "\n")
	if !strings.Contains(notes, fetched.Format("2006-01-02")) || strings.Contains(notes, theirs.Format("2006-01-02")) {
		t.Errorf("zero-dependency notes = %q", notes)
	}

	withDep := lookupAnalysis(2, gradeDate, scanner.Vulnerability{ID: "GO-2025-0020", Reachability: "imported"})
	withDep.Scan = &scanner.ScanInfo{Platform: "linux/amd64", KEVStaleSince: &theirs}
	res, err = Grade(context.Background(), withDep, lookupStore(t), gradeDate, Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if !res.KEVStaleSince.Equal(fetched) || !gradedVuln(t, res, "GO-2025-0020").InKEV {
		t.Errorf("main branch KEVStaleSince = %v, finding %+v", res.KEVStaleSince, gradedVuln(t, res, "GO-2025-0020"))
	}
	if notes := strings.Join(res.Grade.Notes, "\n"); !strings.Contains(notes, fetched.Format("2006-01-02")) || strings.Contains(notes, theirs.Format("2006-01-02")) {
		t.Errorf("main branch notes = %q", notes)
	}
}

// Past the stage's deadline the advisories not yet asked are failed lookups without a request, a fresh fact read with the
// caller's context still answers, and the grade completes.
func TestGrade_StageStopsAtItsDeadline(t *testing.T) {
	prev := advisoryStageTimeout
	t.Cleanup(func() { advisoryStageTimeout = prev })
	advisoryStageTimeout = 200 * time.Millisecond
	h := stubAdvisorySources(t, map[string]string{
		"GO-2025-0021": osvRecord("GO-2025-0021", "LOW"),
		"GO-2025-0022": osvRecord("GO-2025-0022", "LOW"),
	}, nil)
	h.delay = map[string]time.Duration{"GO-2025-0021": time.Minute}
	an := lookupAnalysis(2, gradeDate,
		scanner.Vulnerability{ID: "GO-2025-0021", Reachability: "imported"},
		scanner.Vulnerability{ID: "GO-2025-0022", Reachability: "imported"},
		scanner.Vulnerability{ID: "GO-2025-0023", Reachability: "imported"})
	// a store that, like one over the network, fails a read whose context is done: the fact of GO-2025-0023 is read after the
	// stage's deadline, with the caller's context, which is still alive
	store := ctxStore{lookupStore(t)}
	_ = store.PutAdvisory(context.Background(), &facts.Advisory{ID: "GO-2025-0023", Severity: "HIGH", SeveritySource: "osv", KEVChecked: true, FetchedAt: gradeDate})
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	res, err := Grade(ctx, an, store, gradeDate, Options{Timeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if h.asked("GO-2025-0022") != 0 {
		t.Error("an advisory was asked after the stage's deadline")
	}
	for _, id := range []string{"GO-2025-0021", "GO-2025-0022"} {
		if v := gradedVuln(t, res, id); !v.EnrichmentFailed {
			t.Errorf("%s = %+v, want unknown", id, v)
		}
	}
	if v := gradedVuln(t, res, "GO-2025-0023"); v.Severity != "HIGH" || v.EnrichmentFailed {
		t.Errorf("the fact read after the stage's deadline = %+v", v)
	}
}

// ctxStore is a store whose advisory reads fail once their context is done, as a store over the network does.
type ctxStore struct{ facts.Store }

func (s ctxStore) GetAdvisory(ctx context.Context, id string) (*facts.Advisory, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	return s.Store.GetAdvisory(ctx, id)
}

// An answer in the enricher's cache needs no slot, so it is taken past the cap: with a cap of 2 and no store, two uncached
// advisories that sort first take the slots, and two cached ones are answered in the same grade.
func TestGrade_CachedAnswersArePastTheCap(t *testing.T) {
	records := map[string]string{}
	for _, id := range []string{"GO-2025-0041", "GO-2025-0042", "GO-2025-0043", "GO-2025-0044"} {
		records[id] = osvRecord(id, "LOW")
	}
	h := stubAdvisorySources(t, records, nil)
	h.cacheDir = t.TempDir()
	warm := lookupAnalysis(2, gradeDate, scanner.Vulnerability{ID: "GO-2025-0043", Reachability: "imported"}, scanner.Vulnerability{ID: "GO-2025-0044", Reachability: "imported"})
	if _, err := Grade(context.Background(), warm, nil, gradeDate, Options{Timeout: time.Second}); err != nil {
		t.Fatal(err)
	}
	var vulns []scanner.Vulnerability
	for _, id := range []string{"GO-2025-0041", "GO-2025-0042", "GO-2025-0043", "GO-2025-0044"} {
		vulns = append(vulns, scanner.Vulnerability{ID: id, Reachability: "imported"})
	}
	res, err := Grade(context.Background(), lookupAnalysis(2, gradeDate, vulns...), nil, gradeDate, Options{Timeout: time.Second, MaxAdvisoryLookups: 2})
	if err != nil {
		t.Fatal(err)
	}
	for id := range records {
		if v := gradedVuln(t, res, id); v.Severity != "LOW" || h.asked(id) != 1 {
			t.Errorf("%s = %+v after %d requests", id, v, h.asked(id))
		}
	}
}

// A version 1 finding with a known severity whose known-exploited status was not checked gets it from the catalog by its own
// CVE alias, with no lookup. The finding keeps the analysis's severity (the table's "severity known, no fresh fact" row),
// with or without a store, and the analysis's word, now checked, is what is stored.
func TestGrade_KEVOnlyCheckOfAVersion1Finding(t *testing.T) {
	const id = "GO-2025-0014"
	h := stubAdvisorySources(t, map[string]string{id: osvRecord(id, "LOW", "CVE-2025-0014")}, nil, "CVE-2025-0014")
	store := lookupStore(t)
	an := lookupAnalysis(1, gradeDate.Add(-time.Hour), scanner.Vulnerability{ID: id, Aliases: []string{"CVE-2025-0014"}, Severity: "HIGH",
		SeveritySource: "osv", Reachability: "called", EnrichmentAttempted: true})
	res, err := Grade(context.Background(), an, store, gradeDate, Options{Timeout: time.Second, GradeAdvisoryLookups: true})
	if err != nil {
		t.Fatal(err)
	}
	if v := gradedVuln(t, res, id); !v.KEVChecked || !v.InKEV || v.Severity != "HIGH" || h.asked(id) != 0 {
		t.Errorf("finding = %+v after %d requests", v, h.asked(id))
	}
	if a, ok, _ := store.GetAdvisory(context.Background(), id); !ok || !a.KEVChecked || !a.InKEV || a.Severity != "HIGH" {
		t.Errorf("stored = %+v", a)
	}
	// without a store, the same
	res, err = Grade(context.Background(), an, nil, gradeDate, Options{Timeout: time.Second, GradeAdvisoryLookups: true})
	if err != nil {
		t.Fatal(err)
	}
	if v := gradedVuln(t, res, id); !v.InKEV || v.Severity != "HIGH" {
		t.Errorf("without a store: %+v", v)
	}
	// without the option nothing is looked up: the analysis's severity, KEV unchecked
	res, err = Grade(context.Background(), an, lookupStore(t), gradeDate, Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if v := gradedVuln(t, res, id); v.KEVChecked || v.Severity != "HIGH" {
		t.Errorf("without the option: %+v", v)
	}
}

// A stored answer is stamped with when it was looked up, not when the grade stored it: an answer from the enricher's cache
// keeps the cache entry's time, so it is not fresh for longer than the lookup behind it.
func TestGrade_StoredAnswerKeepsWhenItWasLookedUp(t *testing.T) {
	const id = "GO-2025-0050"
	h := stubAdvisorySources(t, map[string]string{id: osvRecord(id, "LOW")}, nil)
	h.cacheDir = t.TempDir()
	an := lookupAnalysis(2, gradeDate, scanner.Vulnerability{ID: id, Reachability: "imported"})
	if _, err := Grade(context.Background(), an, nil, gradeDate, Options{Timeout: time.Second}); err != nil {
		t.Fatal(err)
	}
	// the cache entry was written 23 hours ago
	looked := time.Now().Add(-23 * time.Hour).UTC().Truncate(time.Second)
	ageCacheEntry(t, h.cacheDir, id, looked)

	store := lookupStore(t)
	if _, err := Grade(context.Background(), an, store, gradeDate, Options{Timeout: time.Second}); err != nil {
		t.Fatal(err)
	}
	a, ok, _ := store.GetAdvisory(context.Background(), id)
	if !ok || !a.FetchedAt.Equal(looked) || h.asked(id) != 1 {
		t.Fatalf("stored = %+v after %d requests, want fetched at %v", a, h.asked(id), looked)
	}
	if facts.Fresh(a.FetchedAt, looked.Add(25*time.Hour), facts.DefaultPolicy.Advisory) {
		t.Error("the stored answer is fresh 25 hours after its lookup")
	}
}

// A version 1 finding whose lookup failed, with a fresh unscored fact newer than the analysis, becomes unscored (not failed)
// under GradeAdvisoryLookups, with no lookup.
func TestGrade_Version1FailedLookupTakesANewerUnscoredFact(t *testing.T) {
	const id = "GO-2025-0051"
	h := stubAdvisorySources(t, map[string]string{id: osvRecord(id, "LOW")}, nil)
	store := lookupStore(t)
	_ = store.PutAdvisory(context.Background(), &facts.Advisory{ID: id, SeveritySource: "unscored", KEVChecked: true, FetchedAt: gradeDate})
	an := lookupAnalysis(1, gradeDate.Add(-time.Hour), failedLookup(id))
	res, err := Grade(context.Background(), an, store, gradeDate, Options{Timeout: time.Second, GradeAdvisoryLookups: true})
	if err != nil {
		t.Fatal(err)
	}
	if v := gradedVuln(t, res, id); v.EnrichmentFailed || v.SeveritySource != "unscored" || v.Severity != "UNKNOWN" || h.asked(id) != 0 {
		t.Errorf("finding = %+v after %d requests", v, h.asked(id))
	}
}

// A version 1 finding with a CVE alias whose known-exploited status was not checked, under GradeAdvisoryLookups: a fresh fact
// newer than the analysis answers it; one older than the analysis does not, and the catalog is read by the fact's CVE (no
// lookup is needed for the KEV status alone).
func TestGrade_Version1KEVCheckFromFacts(t *testing.T) {
	const id, cve = "GO-2025-0052", "CVE-2025-0052"
	finding := scanner.Vulnerability{ID: id, Aliases: []string{cve}, Severity: "HIGH", SeveritySource: "osv", Reachability: "imported", EnrichmentAttempted: true}
	cases := []struct {
		name    string
		factAt  time.Time
		wantKEV bool // the fact says listed, the catalog says not
	}{
		{"newer fact", gradeDate, true},
		{"older fact", gradeDate.Add(-2 * time.Hour), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := stubAdvisorySources(t, map[string]string{id: osvRecord(id, "LOW", cve)}, nil)
			store := lookupStore(t)
			_ = store.PutAdvisory(context.Background(), &facts.Advisory{ID: id, Aliases: []string{cve}, Severity: "HIGH", SeveritySource: "osv",
				KEVChecked: true, InKEV: true, KEVDateAdded: "2025-12-01", FetchedAt: c.factAt})
			an := lookupAnalysis(1, gradeDate.Add(-time.Hour), finding)
			res, err := Grade(context.Background(), an, store, gradeDate, Options{Timeout: time.Second, GradeAdvisoryLookups: true})
			if err != nil {
				t.Fatal(err)
			}
			if v := gradedVuln(t, res, id); !v.KEVChecked || v.InKEV != c.wantKEV || v.Severity != "HIGH" || h.asked(id) != 0 {
				t.Errorf("finding = %+v after %d requests", v, h.asked(id))
			}
		})
	}
}

// ageCacheEntry dates the enricher's cache entry of a lookup by ID at.
func ageCacheEntry(t *testing.T, dir, id string, at time.Time) {
	t.Helper()
	path := filepath.Join(dir, "id-"+id+".json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var entry map[string]any
	if err := json.Unmarshal(data, &entry); err != nil {
		t.Fatal(err)
	}
	entry["fetched_at"] = at.Format(time.RFC3339)
	if data, err = json.Marshal(entry); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// An answer older than the fact the store already has does not replace it: a cached answer from two hours ago leaves a fact
// written an hour ago as it was, though the finding takes the answer.
func TestGrade_AnOlderAnswerDoesNotReplaceANewerFact(t *testing.T) {
	const id = "GO-2025-0054"
	h := stubAdvisorySources(t, map[string]string{id: osvRecord(id, "LOW")}, nil)
	h.cacheDir = t.TempDir()
	an := lookupAnalysis(2, gradeDate, scanner.Vulnerability{ID: id, Reachability: "imported"})
	if _, err := Grade(context.Background(), an, nil, gradeDate, Options{Timeout: time.Second}); err != nil {
		t.Fatal(err)
	}
	ageCacheEntry(t, h.cacheDir, id, time.Now().Add(-2*time.Hour).UTC().Truncate(time.Second))
	store := lookupStore(t)
	written := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	// a fact without an answer (a failed lookup an analysis stored), so the grade looks the advisory up
	_ = store.PutAdvisory(context.Background(), &facts.Advisory{ID: id, SeveritySource: "none", FetchedAt: written})
	res, err := Grade(context.Background(), an, store, gradeDate, Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if v := gradedVuln(t, res, id); v.Severity != "LOW" || h.asked(id) != 1 {
		t.Errorf("finding = %+v after %d requests", v, h.asked(id))
	}
	if a, _, _ := store.GetAdvisory(context.Background(), id); !a.FetchedAt.Equal(written) || a.SeveritySource != "none" {
		t.Errorf("the newer fact was replaced: %+v", a)
	}
}

// What the stage stored for a version 1 analysis is not written again as the analysis's word: an analysis ahead of the clock
// would otherwise restamp the grade's answer with its own date.
func TestGrade_StageAnswerIsNotRestampedByTheAnalysis(t *testing.T) {
	const id = "GO-2025-0055"
	stubAdvisorySources(t, map[string]string{id: osvRecord(id, "LOW")}, nil)
	store := lookupStore(t)
	an := lookupAnalysis(1, time.Now().Add(24*time.Hour), failedLookup(id))
	if _, err := Grade(context.Background(), an, store, gradeDate, Options{Timeout: time.Second, GradeAdvisoryLookups: true}); err != nil {
		t.Fatal(err)
	}
	if a, ok, _ := store.GetAdvisory(context.Background(), id); !ok || a.Severity != "LOW" || a.FetchedAt.After(time.Now()) {
		t.Errorf("stored = %+v, want the grade's answer stamped with its lookup", a)
	}
}

// A version 1 finding's own CVE alias answers its known-exploited status from the catalog when no fact names one: no lookup.
func TestGrade_Version1KEVFromTheFindingCVE(t *testing.T) {
	const id, cve = "GO-2025-0053", "CVE-2025-0053"
	h := stubAdvisorySources(t, map[string]string{id: osvRecord(id, "LOW", cve)}, nil, cve)
	an := lookupAnalysis(1, gradeDate.Add(-time.Hour), scanner.Vulnerability{ID: id, Aliases: []string{cve}, Severity: "HIGH",
		SeveritySource: "osv", Reachability: "imported", EnrichmentAttempted: true})
	res, err := Grade(context.Background(), an, nil, gradeDate, Options{Timeout: time.Second, GradeAdvisoryLookups: true})
	if err != nil {
		t.Fatal(err)
	}
	if v := gradedVuln(t, res, id); !v.KEVChecked || !v.InKEV || v.Severity != "HIGH" || h.asked(id) != 0 {
		t.Errorf("finding = %+v after %d requests", v, h.asked(id))
	}
}

// stageTimeout is the stage's own bound, or half the time left on the caller's context when that is shorter.
func TestStageTimeout(t *testing.T) {
	if d := stageTimeout(context.Background()); d != advisoryStageTimeout {
		t.Errorf("no deadline: %v", d)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if d := stageTimeout(ctx); d > 2*time.Second || d < time.Second {
		t.Errorf("4 s left: %v, want about half", d)
	}
	long, cancelLong := context.WithTimeout(context.Background(), time.Hour)
	defer cancelLong()
	if d := stageTimeout(long); d != advisoryStageTimeout {
		t.Errorf("an hour left: %v", d)
	}
}

// A lookup that fails on a finding whose severity cannot change the letter (another finding already makes it F) leaves the
// letter, and the row lists the advisory in severity_unknown. The failure is not stored.
func TestGrade_FailedLookupThatCannotChangeTheLetterIsListed(t *testing.T) {
	stubAdvisorySources(t, map[string]string{"GO-2025-0007": osvRecord("GO-2025-0007", "CRITICAL")}, []string{"GO-2025-0008"})
	store := lookupStore(t)
	an := lookupAnalysis(2, gradeDate,
		scanner.Vulnerability{ID: "GO-2025-0007", Reachability: "called"},
		scanner.Vulnerability{ID: "GO-2025-0008", Reachability: "called"})
	res, err := Grade(context.Background(), an, store, gradeDate, Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if res.Grade.Pending != nil || res.Grade.Letter != "F" {
		t.Fatalf("letter %q, pending %+v", res.Grade.Letter, res.Grade.Pending)
	}
	found := false
	for _, r := range res.Grade.Rows {
		if r.Module == lookupDep {
			found = true
			if !slices.Equal(r.SeverityUnknown, []string{"GO-2025-0008"}) {
				t.Errorf("severity_unknown = %v", r.SeverityUnknown)
			}
		}
	}
	if !found {
		t.Errorf("no row for %s", lookupDep)
	}
	if _, ok, _ := store.GetAdvisory(context.Background(), "GO-2025-0008"); ok {
		t.Error("a failed lookup was stored")
	}
}

// With StoreOwnLookupsOnly only what the grade learned itself is written: no advisory from the analysis, no fix dated by the
// analysis (its date later than the proxy's, or no proxy date at all), but the grade's own advisory answers, the proxy-dated
// fixes and the module statuses.
func TestGrade_StoreOwnLookupsOnly(t *testing.T) {
	ctx := context.Background()
	stubAdvisorySources(t, map[string]string{"GO-2025-0010": osvRecord("GO-2025-0010", "LOW")}, nil)
	an := lookupAnalysis(1, gradeDate.Add(-time.Hour),
		scanner.Vulnerability{ID: "GO-2025-0009", Severity: "HIGH", SeveritySource: "osv", Reachability: "called", EnrichmentAttempted: true},
		failedLookup("GO-2025-0010"))
	an.Vulns["stdlib"] = []scanner.Vulnerability{advisoryDatedFix()}
	store := lookupStore(t)
	if _, err := Grade(ctx, an, store, gradeDate, Options{Timeout: time.Second, GradeAdvisoryLookups: true, StoreOwnLookupsOnly: true}); err != nil {
		t.Fatal(err)
	}
	if a, ok, _ := store.GetAdvisory(ctx, "GO-2025-0009"); ok {
		t.Errorf("the analysis's advisory was stored: %+v", a)
	}
	if a, ok, _ := store.GetAdvisory(ctx, "GO-2025-0010"); !ok || a.Severity != "LOW" {
		t.Errorf("the grade's own answer was not stored: %+v", a)
	}
	if fx, ok, _ := store.GetFix(ctx, "stdlib", "go1.26.9"); ok {
		t.Errorf("a fix dated by the advisory was stored: %+v", fx)
	}

	// without the option the analysis's word is stored, as before
	plain := lookupStore(t)
	if _, err := Grade(ctx, an, plain, gradeDate, Options{Timeout: time.Second}); err != nil {
		t.Fatal(err)
	}
	if a, ok, _ := plain.GetAdvisory(ctx, "GO-2025-0009"); !ok || a.Severity != "HIGH" || !a.FetchedAt.Equal(an.AnalysedAt) {
		t.Errorf("stored = %+v", a)
	}
	if fx, ok, _ := plain.GetFix(ctx, "stdlib", "go1.26.9"); !ok || fx.Source != scanner.FixDateAdvisory {
		t.Errorf("without the option the advisory-dated fix is stored, as before: %+v", fx)
	}
}

// advisoryDatedFix is a standard-library finding whose fix date can only be the advisory's: the module proxy cannot be reached
// in these tests, and the standard library needs no go.mod read for its fix to be stored.
func advisoryDatedFix() scanner.Vulnerability {
	published := time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC)
	return scanner.Vulnerability{ID: "GO-2025-0030", Reachability: "imported", FixedVersion: "go1.26.9", FixPublishedAt: &published}
}

// An analysis made without the lookups has no word on a fix date either: whatever StoreOwnLookupsOnly says, only a fix date
// that is the module proxy's is written for it.
func TestGrade_SkippedAnalysisWritesNoAdvisoryDatedFix(t *testing.T) {
	ctx := context.Background()
	stubAdvisorySources(t, map[string]string{"GO-2025-0030": osvRecord("GO-2025-0030", "LOW")}, nil)
	an := lookupAnalysis(2, gradeDate)
	an.Vulns["stdlib"] = []scanner.Vulnerability{advisoryDatedFix()}
	store := lookupStore(t)
	if _, err := Grade(ctx, an, store, gradeDate, Options{Timeout: time.Second}); err != nil {
		t.Fatal(err)
	}
	if fx, ok, _ := store.GetFix(ctx, "stdlib", "go1.26.9"); ok {
		t.Errorf("a version 2 analysis's fix date was stored: %+v", fx)
	}
}

// The fix dates and the module status under StoreOwnLookupsOnly, at the level that writes them.
func TestStoreOwnLookupsOnly_Fixes(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/v1.2.0.info"):
			_, _ = w.Write([]byte(`{"Version":"v1.2.0","Time":"2025-12-05T00:00:00Z"}`))
		case strings.HasSuffix(r.URL.Path, ".mod"):
			_, _ = w.Write([]byte("module github.com/example/dep\n\ngo 1.21\n"))
		default:
			http.NotFound(w, r) // v1.3.0 has no proxy date
		}
	}))
	t.Cleanup(srv.Close)
	opts := scanner.FixDateOptions{ProxyURL: srv.URL, Timeout: 5 * time.Second, Now: func() time.Time { return gradeDate }}
	early, late := time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC), time.Date(2025, 12, 20, 0, 0, 0, 0, time.UTC)
	vulns := func() map[string][]scanner.Vulnerability {
		return map[string][]scanner.Vulnerability{lookupDep: {
			{ID: "GO-1", FixedVersion: "v1.2.0", FixPublishedAt: &early}, // the proxy's date is later: module_proxy
			{ID: "GO-2", FixedVersion: "v1.2.0", FixPublishedAt: &late},  // the advisory's date is later: advisory
			{ID: "GO-3", FixedVersion: "v1.3.0", FixPublishedAt: &early}, // no proxy date: advisory
		}}
	}

	own := facts.NewMemory()
	fr := &factReader{store: own, date: gradeDate, analysed: gradeDate, ownOnly: true}
	resolveFixes(ctx, fr, opts, map[string][]scanner.Vulnerability{lookupDep: vulns()[lookupDep][:1]})
	if fx, ok, _ := own.GetFix(ctx, lookupDep, "v1.2.0"); !ok || fx.Source != scanner.FixDateModuleProxy {
		t.Errorf("a proxy-dated fix must be stored: %+v", fx)
	}
	own = facts.NewMemory()
	fr.store = own
	v := vulns()
	resolveFixes(ctx, fr, opts, map[string][]scanner.Vulnerability{lookupDep: v[lookupDep][1:]})
	if v[lookupDep][1].FixDateSource != scanner.FixDateAdvisory || v[lookupDep][2].FixDateSource != scanner.FixDateAdvisory {
		t.Fatalf("fix sources = %q %q", v[lookupDep][1].FixDateSource, v[lookupDep][2].FixDateSource)
	}
	for _, ver := range []string{"v1.2.0", "v1.3.0"} {
		if fx, ok, _ := own.GetFix(ctx, lookupDep, ver); ok {
			t.Errorf("a fix dated by the advisory was stored: %+v", fx)
		}
	}
	// the same without the option stores them, as before
	plain := facts.NewMemory()
	resolveFixes(ctx, &factReader{store: plain, date: gradeDate, analysed: gradeDate}, opts, vulns())
	if _, ok, _ := plain.GetFix(ctx, lookupDep, "v1.3.0"); !ok {
		t.Error("without the option an advisory-dated fix is stored")
	}

}

// A standard library finding's fix needs no Go release of its own: the Go release an analysis gives it is not the grade's
// word, so it is not stored with the grade's own proxy date.
func TestStoreOwnLookupsOnly_StdlibFixRequiresGoIsDropped(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".info") {
			_, _ = w.Write([]byte(`{"Version":"v0.0.1-go1.26.9.linux-amd64","Time":"2025-12-05T00:00:00Z"}`))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	opts := scanner.FixDateOptions{ProxyURL: srv.URL, Timeout: 5 * time.Second, Now: func() time.Time { return gradeDate }}
	early := time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC)
	vulns := map[string][]scanner.Vulnerability{stdlibModule: {{ID: "GO-1", FixedVersion: "go1.26.9", FixPublishedAt: &early, FixRequiresGo: "9.99"}}}
	own := facts.NewMemory()
	resolveFixes(ctx, &factReader{store: own, date: gradeDate, analysed: gradeDate, ownOnly: true}, opts, vulns)
	if v := vulns[stdlibModule][0]; v.FixDateSource != scanner.FixDateModuleProxy || v.FixRequiresGo == "9.99" {
		t.Errorf("finding = %+v", v)
	}
	if fx, ok, _ := own.GetFix(ctx, stdlibModule, "go1.26.9"); !ok || fx.RequiresGo == "9.99" {
		t.Errorf("stored fix = %+v %v, want the proxy's date without the analysis's Go release", fx, ok)
	}
	// without a store the graded finding does not keep it either
	vulns[stdlibModule][0].FixRequiresGo = "9.99"
	resolveFixes(ctx, &factReader{date: gradeDate, analysed: gradeDate}, opts, vulns)
	if v := vulns[stdlibModule][0]; v.FixDateSource != scanner.FixDateModuleProxy || v.FixRequiresGo != "" {
		t.Errorf("without a store: finding = %+v", v)
	}
}

// Advisories that keep failing cannot take every slot of the cap on every grade: each grade starts its pass at another place
// in the sorted IDs, so an advisory that sorts after them is asked within a few grades once their cache entries expire.
func TestGrade_FailingAdvisoriesDoNotStarveTheRest(t *testing.T) {
	const real = "GO-2025-0300"
	failing := []string{"GO-0000-0001", "GO-0000-0002"}
	h := stubAdvisorySources(t, map[string]string{real: osvRecord(real, "LOW")}, failing)
	h.cacheDir = t.TempDir()
	start := 0
	lookupStart = func() int { start++; return start - 1 }
	an := lookupAnalysis(2, gradeDate,
		scanner.Vulnerability{ID: failing[0], Reachability: "imported"},
		scanner.Vulnerability{ID: failing[1], Reachability: "imported"},
		scanner.Vulnerability{ID: real, Reachability: "imported"})
	for grade := 1; grade <= 3 && h.asked(real) == 0; grade++ {
		if _, err := Grade(context.Background(), an, nil, gradeDate, Options{Timeout: time.Second, MaxAdvisoryLookups: 2}); err != nil {
			t.Fatal(err)
		}
		for _, id := range failing {
			if h.asked(id) > 0 {
				ageCacheEntry(t, h.cacheDir, id, time.Now().Add(-48*time.Hour))
			}
		}
	}
	if h.asked(real) != 1 {
		t.Errorf("after three grades the advisory behind the failing ones was asked %d times; requests = %v", h.asked(real), h.osv)
	}
}

// A known-exploited status the grade could not read (the catalog is down) is taken from the fact the answer replaces.
func TestGrade_StoredAnswerKeepsTheOldFactsKEVStatus(t *testing.T) {
	const id, cve = "GO-2025-0310", "CVE-2025-0310"
	h := stubAdvisorySources(t, map[string]string{id: osvRecord(id, "LOW", cve)}, nil)
	h.kevDown = true
	store := lookupStore(t)
	_ = store.PutAdvisory(context.Background(), &facts.Advisory{ID: id, Aliases: []string{cve}, KEVChecked: true, InKEV: true,
		KEVDateAdded: "2025-12-01", FetchedAt: gradeDate.Add(-time.Hour)})
	if _, err := Grade(context.Background(), lookupAnalysis(2, gradeDate, scanner.Vulnerability{ID: id, Reachability: "imported"}), store, gradeDate, Options{Timeout: time.Second}); err != nil {
		t.Fatal(err)
	}
	a, ok, _ := store.GetAdvisory(context.Background(), id)
	if !ok || h.asked(id) != 1 || a.Severity != "LOW" || !a.KEVChecked || !a.InKEV || a.KEVDateAdded != "2025-12-01" {
		t.Errorf("stored = %+v after %d requests, want the lookup's severity and the old fact's KEV status", a, h.asked(id))
	}
}

// Run with the lookups moved to the grade (SkipAdvisoryLookups and GradeAdvisoryLookups) gives the grade Run gives without
// them, when every source answers: the same enricher and catalogs answer either way. The scanner stub stands in for the scan
// with its lookups (what the enricher sets) and without them (nothing), and the sources answer the grade's lookups alike.
func TestRun_LookupsAtGradeTimeMatchRun(t *testing.T) {
	dir := depModule(t)
	stubAdvisorySources(t, map[string]string{
		"GO-2025-0011": osvRecord("GO-2025-0011", "HIGH", "CVE-2025-0011"),
		"GO-2025-0012": osvRecord("GO-2025-0012", "MEDIUM", "CVE-2025-0012"),
	}, nil, "CVE-2025-0012")
	epss, pct := 0.25, 0.5
	published := time.Date(2025, 11, 1, 0, 0, 0, 0, time.UTC)
	looked := []scanner.Vulnerability{
		{ID: "GO-2025-0011", Aliases: []string{"CVE-2025-0011"}, Severity: "HIGH", SeveritySource: "osv", Reachability: "called",
			EnrichmentAttempted: true, KEVChecked: true, EPSSScore: &epss, EPSSPercentile: &pct, EPSSDate: "2026-01-01", PublishedAt: &published},
		{ID: "GO-2025-0012", Aliases: []string{"CVE-2025-0012"}, Severity: "MEDIUM", SeveritySource: "osv", Reachability: "imported",
			EnrichmentAttempted: true, KEVChecked: true, InKEV: true, KEVDateAdded: "2025-12-01", EPSSScore: &epss, EPSSPercentile: &pct,
			EPSSDate: "2026-01-01", PublishedAt: &published},
	}
	prev := scanVulns
	t.Cleanup(func() { scanVulns = prev })
	scanVulns = func(_ context.Context, _ string, opts scanner.VulnScanOptions) (map[string][]scanner.Vulnerability, []string, bool, error) {
		if opts.Info != nil {
			*opts.Info = scanner.ScanInfo{Platform: "linux/amd64", GoVersion: "go1.26.0"}
		}
		out := slices.Clone(looked)
		if opts.SkipAdvisoryLookups {
			for i := range out {
				scanner.ClearAdvisoryAnswer(&out[i])
			}
		}
		return map[string][]scanner.Vulnerability{lookupDep: out}, nil, true, nil
	}

	run := func(skip bool) *Result {
		t.Helper()
		res, err := Run(context.Background(), Options{Path: dir, DirectOnly: true, Now: gradeDate, Timeout: time.Second, Facts: lookupStore(t),
			SkipAdvisoryLookups: skip, GradeAdvisoryLookups: skip})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	want, got := run(false), run(true)
	// go mod verify cannot run without the network, so the grade is Pending on the checksum; the rows are graded all the same
	var letter string
	for _, r := range want.Grade.Rows {
		if r.Module == lookupDep {
			letter = string(r.Letter)
		}
	}
	if letter != "D" {
		t.Fatalf("the dependency's row is %q, want D (a called high): %+v", letter, want.Grade.Rows)
	}
	a, _ := json.Marshal(got.Grade)
	b, _ := json.Marshal(want.Grade)
	if string(a) != string(b) {
		t.Errorf("the grade with the lookups at grade time differs:\n%s\n%s", a, b)
	}
	for _, id := range []string{"GO-2025-0011", "GO-2025-0012"} {
		g, w := gradedVuln(t, got, id), gradedVuln(t, want, id)
		if g.Severity != w.Severity || g.InKEV != w.InKEV || g.KEVChecked != w.KEVChecked || *g.EPSSScore != *w.EPSSScore {
			t.Errorf("%s: %+v, want %+v", id, g, w)
		}
	}
}

// The default start of a grade's pass varies from grade to grade over every place, whatever the number of IDs.
func TestLookupStart_Varies(t *testing.T) {
	for _, n := range []int{500, 1000} {
		seen := map[int]bool{}
		for range 200 {
			start := lookupStart() % n
			if start < 0 {
				start += n
			}
			seen[start] = true
		}
		if len(seen) <= 50 {
			t.Errorf("%d IDs: %d distinct starts in 200 grades", n, len(seen))
		}
	}
}

// A fresh standard library fix in the store gives its date, not a Go release stored with it earlier.
func TestResolveFixes_StoredStdlibFixHasNoGoRelease(t *testing.T) {
	ctx := context.Background()
	store := facts.NewMemory()
	_ = store.PutFix(ctx, &facts.Fix{Module: stdlibModule, Version: "go1.26.9", ReleasedAt: time.Date(2025, 12, 5, 0, 0, 0, 0, time.UTC),
		Source: scanner.FixDateModuleProxy, RequiresGo: "9.99", FetchedAt: gradeDate})
	vulns := map[string][]scanner.Vulnerability{stdlibModule: {{ID: "GO-1", FixedVersion: "go1.26.9"}}}
	resolveFixes(ctx, &factReader{store: store, date: gradeDate, analysed: gradeDate}, scanner.FixDateOptions{}, vulns)
	if v := vulns[stdlibModule][0]; v.FixReleasedAt == nil || v.FixDateSource != scanner.FixDateModuleProxy || v.FixRequiresGo != "" {
		t.Errorf("finding = %+v", v)
	}
}

// Under StoreOwnLookupsOnly a grade still writes the module statuses it read itself.
func TestGrade_StoreOwnLookupsOnlyWritesModuleStatuses(t *testing.T) {
	const dep = "example.org/dep"
	stubAdvisorySources(t, nil, nil)
	inner := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = inner })
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "proxy.golang.org" {
			return inner.RoundTrip(r)
		}
		reply := func(body string) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header), Request: r}, nil
		}
		switch p := r.URL.Path; {
		case strings.HasSuffix(p, "/@v/list"):
			return reply("v1.0.0\n")
		case strings.HasSuffix(p, ".mod"):
			return reply("module " + dep + "\n\ngo 1.21\n")
		case strings.HasSuffix(p, ".info"), strings.HasSuffix(p, "/@latest"):
			return reply(`{"Version":"v1.0.0","Time":"2025-11-01T00:00:00Z","Origin":{"VCS":"git","URL":"https://gitlab.com/example/dep"}}`)
		}
		return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header), Request: r}, nil
	})
	an := lookupAnalysis(1, gradeDate)
	an.Graph.Dependencies = map[string]*resolver.Dependency{
		dep: {Module: parser.Module{Path: dep, Version: "v1.0.0"}, Direct: true, UsedBy: []string{"github.com/example/app"}},
	}
	an.Vulns = map[string][]scanner.Vulnerability{}
	store := facts.NewMemory()
	if _, err := Grade(context.Background(), an, store, gradeDate, Options{Timeout: 5 * time.Second, StoreOwnLookupsOnly: true}); err != nil {
		t.Fatal(err)
	}
	if m, ok, _ := store.GetModule(context.Background(), dep, "v1.0.0"); !ok {
		t.Errorf("the module status was not written: %+v", m)
	}
}
