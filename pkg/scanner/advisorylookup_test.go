package scanner

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// osvRecords answers OSV's /v1/vulns/<id> from a map (a missing ID is a 404) and fails the test on any other host. It counts
// the requests by path.
func osvRecords(t *testing.T, records map[string]string, status int) (http.RoundTripper, map[string]int) {
	t.Helper()
	asked := map[string]int{}
	return roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != osvHost {
			t.Errorf("request to %s: only OSV may be asked here", req.URL)
			return nil, io.ErrUnexpectedEOF
		}
		asked[req.URL.Path]++
		id := strings.TrimPrefix(req.URL.Path, "/v1/vulns/")
		code, body := status, records[id]
		if code == http.StatusOK && body == "" {
			code, body = http.StatusNotFound, `{"code":5,"message":"Bug not found"}`
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	}), asked
}

// The aliases come from OSV's record of the ID, and a cache hit has them too.
func TestLookupAdvisory_AliasesComeFromOSVsRecord(t *testing.T) {
	rt, asked := osvRecords(t, map[string]string{
		"GO-2026-0001": `{"id":"GO-2026-0001","aliases":["CVE-2026-1111","GHSA-aaaa-bbbb-cccc","not an id","GO-2026-0001"],"published":"2026-01-02T00:00:00Z","database_specific":{"severity":"HIGH"}}`,
	}, http.StatusOK)
	e := newEnricherWithTransport(t, rt, "", nil)

	a, _ := e.LookupAdvisory(context.Background(), "GO-2026-0001")
	if a.Failed || a.Severity != "HIGH" || a.Source != "osv" || a.PublishedAt == nil || !a.Record || a.Cached {
		t.Fatalf("answer = %+v", a)
	}
	if want := []string{"CVE-2026-1111", "GHSA-aaaa-bbbb-cccc"}; !slices.Equal(a.Aliases, want) || a.CVE() != "CVE-2026-1111" {
		t.Errorf("aliases = %v, CVE = %q, want %v", a.Aliases, a.CVE(), want)
	}

	again, _ := e.LookupAdvisory(context.Background(), "GO-2026-0001")
	if asked["/v1/vulns/GO-2026-0001"] != 1 {
		t.Errorf("OSV was asked %d times, want once (the second answer comes from the cache)", asked["/v1/vulns/GO-2026-0001"])
	}
	if again.Severity != "HIGH" || !slices.Equal(again.Aliases, a.Aliases) || !again.Record || !again.Cached {
		t.Errorf("cached answer = %+v", again)
	}
}

// Without a severity on its own record, the advisory is resolved from the records of OSV's aliases, not from any the caller
// knows of: LookupAdvisory takes the ID alone.
func TestLookupAdvisory_FollowsOSVsAliasesOnly(t *testing.T) {
	rt, asked := osvRecords(t, map[string]string{
		"GO-2026-0002":        `{"id":"GO-2026-0002","aliases":["GHSA-cccc-dddd-eeee"]}`,
		"GHSA-cccc-dddd-eeee": `{"id":"GHSA-cccc-dddd-eeee","database_specific":{"severity":"CRITICAL"}}`,
	}, http.StatusOK)
	e := newEnricherWithTransport(t, rt, "", nil)

	a, _ := e.LookupAdvisory(context.Background(), "GO-2026-0002")
	if a.Failed || a.Severity != "CRITICAL" || a.SeverityAlias != "GHSA-cccc-dddd-eeee" {
		t.Fatalf("answer = %+v", a)
	}
	if len(asked) != 2 {
		t.Errorf("requests = %v, want the record and its one alias", asked)
	}

	// Enrich keeps reading the finding's own aliases, as before
	v := &Vulnerability{ID: "GO-2026-0003", Severity: "UNKNOWN", Aliases: []string{"GHSA-cccc-dddd-eeee"}}
	e.Enrich(context.Background(), v)
	if v.Severity != "CRITICAL" || !slices.Equal(v.Aliases, []string{"GHSA-cccc-dddd-eeee"}) {
		t.Errorf("Enrich = %+v", v)
	}
}

// A record without a severity, for an ID with no CVE, is an answer: unscored. A 404 on the ID's own record is a failed lookup,
// cached (the next answer makes no request), while Enrich keeps reading a 404 as unscored. A 5xx is a failed lookup; a
// malformed ID makes no request.
func TestLookupAdvisory_UnscoredFailedAndMalformed(t *testing.T) {
	rt, asked := osvRecords(t, map[string]string{"GO-2026-0200": `{"id":"GO-2026-0200"}`}, http.StatusOK)
	e := newEnricherWithTransport(t, rt, "", nil)
	a, _ := e.LookupAdvisory(context.Background(), "GO-2026-0200")
	if a.Failed || a.Source != "unscored" || a.Severity != "" || !a.Record || a.Aliases != nil || a.Cached {
		t.Errorf("unscored answer = %+v", a)
	}

	a, _ = e.LookupAdvisory(context.Background(), "GO-2026-0404")
	if !a.Failed || a.Source != "none" || a.Record || len(a.Errors) == 0 || !strings.Contains(a.Errors[0], noRecordReason) {
		t.Errorf("404 answer = %+v", a)
	}
	a, _ = e.LookupAdvisory(context.Background(), "GO-2026-0404")
	if !a.Failed || !a.Cached || asked["/v1/vulns/GO-2026-0404"] != 1 {
		t.Errorf("cached 404 answer = %+v after %v", a, asked)
	}
	v := &Vulnerability{ID: "GO-2026-0404", Severity: "UNKNOWN"}
	e.Enrich(context.Background(), v)
	if v.SeveritySource != "unscored" || v.EnrichmentFailed || asked["/v1/vulns/GO-2026-0404"] != 2 {
		t.Errorf("Enrich after a 404 lookup = %+v after %v (it asks again and keeps its own rule)", v, asked)
	}
	// An unscored entry that Enrich wrote for a 404 is not the lookup's: the lookup still answers from its own cached failure.
	a, _ = e.LookupAdvisory(context.Background(), "GO-2026-0404")
	if !a.Failed || !a.Cached || asked["/v1/vulns/GO-2026-0404"] != 2 {
		t.Errorf("lookup after Enrich = %+v after %v", a, asked)
	}

	down, downAsked := osvRecords(t, nil, http.StatusServiceUnavailable)
	e = newEnricherWithTransport(t, down, "", nil)
	a, _ = e.LookupAdvisory(context.Background(), "GO-2026-0503")
	if !a.Failed || a.Source != "none" || a.Record || a.Cached || len(a.Errors) == 0 || strings.Contains(a.Errors[0], otherRecordReason) {
		t.Errorf("503 answer = %+v", a)
	}
	if again, _ := e.LookupAdvisory(context.Background(), "GO-2026-0503"); again.Cached && len(again.Errors) > 0 && strings.Contains(again.Errors[0], otherRecordReason) {
		t.Errorf("503 was cached as a record of another advisory: %+v", again)
	}

	n := len(downAsked)
	a, _ = e.LookupAdvisory(context.Background(), "../../etc/passwd")
	if !a.Failed || len(downAsked) != n || ValidVulnID("../../etc/passwd") || !ValidVulnID("GO-2026-0503") {
		t.Errorf("malformed ID: answer %+v, requests %v", a, downAsked)
	}
}

// A lookup by a CVE ID that OSV does not answer fails, and NVD is not asked by the ID itself: without OSV's record there is
// nothing to follow. The failure is cached as such, so the next lookup and CachedAdvisory give the same answer.
func TestLookupAdvisory_CVEIDWithNoOSVAnswerFails(t *testing.T) {
	down, asked := osvRecords(t, nil, http.StatusServiceUnavailable) // any request to NVD or GitHub fails the test
	e := newEnricherWithTransport(t, down, "", nil)
	const id = "CVE-2024-23653"
	a, _ := e.LookupAdvisory(context.Background(), id)
	if !a.Failed || a.Severity != "" || a.Cached || len(a.Errors) == 0 || !strings.Contains(a.Errors[0], osvNoAnswerReason) {
		t.Fatalf("fresh answer = %+v", a)
	}
	again, _ := e.LookupAdvisory(context.Background(), id)
	if !again.Failed || !again.Cached || len(again.Errors) == 0 || !strings.Contains(again.Errors[0], osvNoAnswerReason) {
		t.Errorf("second answer = %+v", again)
	}
	if c, ok := e.CachedAdvisory(id); !ok || !c.Failed || len(c.Errors) == 0 || !strings.Contains(c.Errors[0], osvNoAnswerReason) {
		t.Errorf("CachedAdvisory = %+v, %t", c, ok)
	}
	if asked["/v1/vulns/"+id] != 1 {
		t.Errorf("OSV asked %v", asked)
	}
}

// OSV's answer must be the record of the ID asked for: a record of another ID is a failed lookup, nothing of it is used, and the
// failure is cached (the next answer makes no request). A record of another ID that Enrich cached is not served either, while
// Enrich keeps using it as before.
func TestLookupAdvisory_RecordOfAnotherIDFails(t *testing.T) {
	rt, asked := osvRecords(t, map[string]string{
		"GO-2026-0005": `{"id":"GO-2026-9999","aliases":["CVE-2026-5555"],"database_specific":{"severity":"LOW"}}`,
		"GO-2026-0006": `{"id":"GO-2026-9998","database_specific":{"severity":"HIGH"}}`,
	}, http.StatusOK)
	e := newEnricherWithTransport(t, rt, "", nil)
	for i := range 2 {
		a, _ := e.LookupAdvisory(context.Background(), "GO-2026-0005")
		if !a.Failed || a.Record || a.Aliases != nil || a.Severity != "" || a.Cached != (i == 1) {
			t.Errorf("answer %d = %+v", i, a)
		}
	}
	if asked["/v1/vulns/GO-2026-0005"] != 1 {
		t.Errorf("requests = %v, want one (the failure is cached)", asked)
	}

	v := &Vulnerability{ID: "GO-2026-0006", Severity: "UNKNOWN"}
	e.Enrich(context.Background(), v)
	if v.Severity != "HIGH" {
		t.Errorf("Enrich = %+v, want the record's severity as before", v)
	}
	if a, _ := e.LookupAdvisory(context.Background(), "GO-2026-0006"); !a.Failed || a.Cached || a.Severity != "" {
		t.Errorf("lookup after Enrich cached another ID's record = %+v", a)
	}
}

// CachedAdvisory answers from the cache only, with LookupAdvisory's rules, and never makes a request.
func TestCachedAdvisory(t *testing.T) {
	rt, asked := osvRecords(t, map[string]string{"GO-2026-0007": `{"id":"GO-2026-0007","database_specific":{"severity":"MEDIUM"}}`}, http.StatusOK)
	e := newEnricherWithTransport(t, rt, "", nil)
	if _, ok := e.CachedAdvisory("GO-2026-0007"); ok || len(asked) != 0 {
		t.Fatalf("a cold cache answered, or a request was made: %v", asked)
	}
	e.LookupAdvisory(context.Background(), "GO-2026-0007")
	e.LookupAdvisory(context.Background(), "GO-2026-0404")
	if a, ok := e.CachedAdvisory("GO-2026-0007"); !ok || a.Severity != "MEDIUM" || !a.Cached {
		t.Errorf("cached answer = %+v %v", a, ok)
	}
	if a, ok := e.CachedAdvisory("GO-2026-0404"); !ok || !a.Failed {
		t.Errorf("cached 404 = %+v %v", a, ok)
	}
	if _, ok := e.CachedAdvisory("../x"); ok || asked["/v1/vulns/GO-2026-0007"] != 1 {
		t.Errorf("requests = %v", asked)
	}
}

// An entry of a lookup by ID with a version other than idCacheVersion is a miss.
func TestLookupAdvisory_OldCacheEntryIsAMiss(t *testing.T) {
	rt, asked := osvRecords(t, map[string]string{
		"GO-2026-0004": `{"id":"GO-2026-0004","aliases":["CVE-2026-4444"],"database_specific":{"severity":"LOW"}}`,
	}, http.StatusOK)
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	e := newEnricherWithTransport(t, rt, "", func() time.Time { return now })
	old := `{"version":99,"fetched_at":"2026-03-01T12:00:00Z","result":{"severity":"HIGH","source":"osv"}}`
	if err := os.WriteFile(filepath.Join(e.cacheDir, "id-GO-2026-0004.json"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	a, _ := e.LookupAdvisory(context.Background(), "GO-2026-0004")
	if asked["/v1/vulns/GO-2026-0004"] != 1 || a.Severity != "LOW" || a.CVE() != "CVE-2026-4444" {
		t.Errorf("answer = %+v after %v", a, asked)
	}
}

// An entry Enrich wrote may rest on aliases the caller supplied, so a lookup by ID never reads it: the two keep separate
// cache entries, and each leaves the other's alone. The lookup asks OSV and follows only the aliases of OSV's own record.
func TestLookupAdvisory_EnrichEntryIsAMiss(t *testing.T) {
	rt, asked := osvRecords(t, map[string]string{
		"GO-2026-0010":        `{"id":"GO-2026-0010"}`,
		"GHSA-ffff-gggg-hhhh": `{"id":"GHSA-ffff-gggg-hhhh","database_specific":{"severity":"CRITICAL"}}`,
	}, http.StatusOK)
	e := newEnricherWithTransport(t, rt, "", nil)

	v := &Vulnerability{ID: "GO-2026-0010", Severity: "UNKNOWN", Aliases: []string{"GHSA-ffff-gggg-hhhh"}}
	e.Enrich(context.Background(), v)
	if v.Severity != "CRITICAL" {
		t.Fatalf("Enrich = %+v", v)
	}
	if a, ok := e.CachedAdvisory("GO-2026-0010"); ok || a.Severity != "" {
		t.Errorf("CachedAdvisory served an entry Enrich wrote: %+v", a)
	}
	n := asked["/v1/vulns/GO-2026-0010"]
	a, _ := e.LookupAdvisory(context.Background(), "GO-2026-0010")
	if a.Severity != "" || a.Cached || a.Source != "unscored" || asked["/v1/vulns/GO-2026-0010"] != n+1 {
		t.Errorf("LookupAdvisory served an entry Enrich wrote: %+v after %v", a, asked)
	}
	if again, ok := e.CachedAdvisory("GO-2026-0010"); !ok || again.Severity != "" {
		t.Errorf("cached lookup = %+v %v", again, ok)
	}
	// The lookup leaves Enrich's own entry as it was.
	v = &Vulnerability{ID: "GO-2026-0010", Severity: "UNKNOWN"}
	e.Enrich(context.Background(), v)
	if v.Severity != "CRITICAL" || v.SeverityAlias != "GHSA-ffff-gggg-hhhh" {
		t.Errorf("Enrich after the lookup = %+v, want its own cached answer", v)
	}
}

// An entry holding an answer must say OSV's record of this very ID gave it.
func TestLookupAdvisory_AnswerWithoutItsRecordIsNotServed(t *testing.T) {
	rt, _ := osvRecords(t, map[string]string{"GO-2026-0011": `{"id":"GO-2026-0011"}`}, http.StatusOK)
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	e := newEnricherWithTransport(t, rt, "", func() time.Time { return now })
	entry := fmt.Sprintf(`{"version":%d,"fetched_at":"2026-03-01T12:00:00Z","result":{"severity":"HIGH","source":"osv"}}`, idCacheVersion)
	if err := os.WriteFile(filepath.Join(e.cacheDir, "id-GO-2026-0011.json"), []byte(entry), 0o600); err != nil {
		t.Fatal(err)
	}
	if a, _ := e.LookupAdvisory(context.Background(), "GO-2026-0011"); a.Severity == "HIGH" && a.Cached {
		t.Errorf("served an answer with no record of the ID: %+v", a)
	}
}

// An answer says when it was looked up: the time of the request for a lookup, and the time of the cache entry for an answer
// from the cache, however long after it is read.
func TestAdvisoryAnswer_FetchedAt(t *testing.T) {
	rt, asked := osvRecords(t, map[string]string{"GO-2026-0009": `{"id":"GO-2026-0009","database_specific":{"severity":"LOW"}}`}, http.StatusOK)
	looked := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	now := looked
	e := newEnricherWithTransport(t, rt, "", func() time.Time { return now })
	if a, _ := e.LookupAdvisory(context.Background(), "GO-2026-0009"); a.Cached || !a.FetchedAt.Equal(looked) {
		t.Errorf("lookup = %+v, want fetched at %v", a, looked)
	}
	now = looked.Add(23 * time.Hour)
	if a, ok := e.CachedAdvisory("GO-2026-0009"); !ok || !a.FetchedAt.Equal(looked) {
		t.Errorf("cached = %+v %v, want fetched at %v", a, ok, looked)
	}
	if a, _ := e.LookupAdvisory(context.Background(), "GO-2026-0009"); !a.Cached || !a.FetchedAt.Equal(looked) || asked["/v1/vulns/GO-2026-0009"] != 1 {
		t.Errorf("lookup from the cache = %+v after %v", a, asked)
	}
}

// A record of another ID does not change from one hour to the next: that failure is cached as long as an answer. A 404 on the
// ID's own record is an ordinary failure, cached for an hour, since OSV may not have taken the advisory in yet; so is a failed
// request.
func TestLookupAdvisory_OtherRecordIsCachedADay(t *testing.T) {
	rt, asked := osvRecords(t, map[string]string{"GO-2026-0030": `{"id":"GO-2026-9030"}`}, http.StatusOK)
	looked := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	now := looked
	e := newEnricherWithTransport(t, rt, "", func() time.Time { return now })
	for _, id := range []string{"GO-2026-0404", "GO-2026-0030"} {
		if a, _ := e.LookupAdvisory(context.Background(), id); !a.Failed {
			t.Fatalf("%s: answer = %+v", id, a)
		}
	}
	now = looked.Add(50 * time.Minute)
	if a, ok := e.CachedAdvisory("GO-2026-0404"); !ok || !a.Failed {
		t.Errorf("a 404 after 50 minutes: cached = %+v %v, want the failure still cached", a, ok)
	}
	now = looked.Add(2 * time.Hour)
	if _, ok := e.CachedAdvisory("GO-2026-0404"); ok {
		t.Error("a 404 on the ID's own record is cached for more than an hour")
	}
	now = looked.Add(23 * time.Hour)
	if a, ok := e.CachedAdvisory("GO-2026-0030"); !ok || !a.Failed {
		t.Errorf("another ID's record after 23 hours: cached = %+v %v, want the failure still cached", a, ok)
	}
	now = looked.Add(25 * time.Hour)
	if _, ok := e.CachedAdvisory("GO-2026-0030"); ok {
		t.Error("another ID's record after 25 hours is still cached")
	}
	if len(asked) != 2 {
		t.Errorf("requests = %v", asked)
	}

	down, _ := osvRecords(t, nil, http.StatusServiceUnavailable)
	now = looked
	e = newEnricherWithTransport(t, down, "", func() time.Time { return now })
	e.LookupAdvisory(context.Background(), "GO-2026-0503")
	now = looked.Add(2 * time.Hour)
	if _, ok := e.CachedAdvisory("GO-2026-0503"); ok {
		t.Error("a failed request is cached for more than an hour")
	}
}

// A lookup cut off by its context (the caller's deadline) is not a failure of the sources: nothing is cached, and the next
// lookup asks again.
func TestLookupAdvisory_CancelledLookupIsNotCached(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		cancel()
		return nil, context.Canceled
	})
	e := newEnricherWithTransport(t, rt, "", nil)
	if a, _ := e.LookupAdvisory(ctx, "GO-2026-0031"); !a.Failed {
		t.Fatalf("answer = %+v", a)
	}
	if a, ok := e.CachedAdvisory("GO-2026-0031"); ok {
		t.Errorf("a lookup cut off by its context was cached: %+v", a)
	}
	v := &Vulnerability{ID: "GO-2026-0031", Severity: "UNKNOWN"}
	e.Enrich(ctx, v)
	if _, err := os.Stat(e.cacheFilePath("GO-2026-0031", false)); err == nil {
		t.Error("Enrich cut off by its context left a cache entry")
	}
}

// Enrich's cache entries are as they were before the lookups by ID: no aliases, record flag or record id.
func TestVulnEnrich_CacheEntryHasNoRecordFields(t *testing.T) {
	rt, _ := osvRecords(t, map[string]string{
		"GO-2026-0032":        `{"id":"GO-2026-0032","aliases":["GHSA-jjjj-kkkk-llll"]}`,
		"GHSA-jjjj-kkkk-llll": `{"id":"GHSA-jjjj-kkkk-llll","aliases":["CVE-2026-3232"],"database_specific":{"severity":"HIGH"}}`,
		"GO-2026-0033":        `{"id":"GO-2026-0033","aliases":["CVE-2026-3333"],"database_specific":{"severity":"LOW"}}`,
	}, http.StatusOK)
	e := newEnricherWithTransport(t, rt, "", nil)
	for _, v := range []*Vulnerability{
		{ID: "GO-2026-0032", Severity: "UNKNOWN", Aliases: []string{"GHSA-jjjj-kkkk-llll"}},
		{ID: "GO-2026-0033", Severity: "UNKNOWN"},
	} {
		e.Enrich(context.Background(), v)
		if v.Severity == "UNKNOWN" {
			t.Fatalf("Enrich = %+v", v)
		}
		data, err := os.ReadFile(e.cacheFilePath(v.ID, false))
		if err != nil {
			t.Fatal(err)
		}
		for _, field := range []string{`"aliases"`, `"osv_record"`, `"record_id"`} {
			if strings.Contains(string(data), field) {
				t.Errorf("%s: Enrich's entry has %s: %s", v.ID, field, data)
			}
		}
	}
}

// recordAliases keeps only GHSA and CVE aliases, and at most maxRecordAliases of them.
func TestRecordAliases_PrefixesAndCap(t *testing.T) {
	if got := recordAliases("GO-2026-0001", []string{"GO-2026-0002", "PYSEC-2026-1", "CVE-2026-1", "GHSA-aaaa-bbbb-cccc"}); !slices.Equal(got, []string{"CVE-2026-1", "GHSA-aaaa-bbbb-cccc"}) {
		t.Errorf("aliases = %v", got)
	}
	var many []string
	for i := range maxRecordAliases + 6 {
		many = append(many, fmt.Sprintf("CVE-2026-%04d", i))
	}
	if got := recordAliases("GO-2026-0001", many); len(got) != maxRecordAliases || got[0] != "CVE-2026-0000" {
		t.Errorf("%d aliases, first %q", len(got), got[0])
	}
}

// An alias entry is replaced by a rename, never written in place, so a reader sees the old entry or the new one, never part of
// one: a hard link to the old file keeps the old content, and no temporary file is left behind.
func TestSaveAliasCache_ReplacesTheFile(t *testing.T) {
	e := newEnricherWithTransport(t, roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, io.ErrUnexpectedEOF }), "", nil)
	e.saveAliasCache("GHSA-mmmm-nnnn-pppp", "LOW")
	path := e.aliasCacheFilePath("GHSA-mmmm-nnnn-pppp")
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "old.json")
	if err := os.Link(path, link); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
	e.saveAliasCache("GHSA-mmmm-nnnn-pppp", "CRITICAL")
	if sev, hit := e.loadAliasCache("GHSA-mmmm-nnnn-pppp"); !hit || sev != "CRITICAL" {
		t.Errorf("entry = %q %v", sev, hit)
	}
	if kept, _ := os.ReadFile(link); string(kept) != string(old) {
		t.Errorf("the entry was written in place: the old file now holds %s", kept)
	}
	if tmp, _ := filepath.Glob(filepath.Join(e.cacheDir, "tmp-*")); len(tmp) != 0 {
		t.Errorf("temporary files left: %v", tmp)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != cacheFileMode {
		t.Errorf("mode = %v %v", fi, err)
	}
}
