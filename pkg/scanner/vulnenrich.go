package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	osvHost        = "api.osv.dev"
	nvdHost        = "services.nvd.nist.gov"
	ghsaHost       = "api.github.com"
	enrichMaxBytes = 512 * 1024 // 512 KB per spec
	cacheSubDir    = "unisupply/vuln"
	cacheTTL       = 24 * time.Hour
	cacheFailTTL   = 1 * time.Hour
	// cacheRateLimitFailTTL bounds how long a failure caused by NVD rate
	// limiting is remembered, so the next scan retries soon instead of
	// reporting the same unanswered lookup for an hour.
	cacheRateLimitFailTTL = 2 * time.Minute
	cacheFileMode         = 0o600
	cacheDirMode          = 0o700
	cacheFallbackBase     = "unisupply-vuln-cache"
	// currentCacheVersion must be incremented when the on-disk shape changes
	// in a backward-incompatible way. Entries with a different version are
	// treated as cache misses, providing a one-time self-healing invalidation.
	currentCacheVersion = 1

	// idCacheVersion is the same for the entries of lookups by ID, which have their own files.
	idCacheVersion = 1

	// maxRecordAliases caps the aliases kept from one OSV record. A Go advisory lists a handful; the cap only bounds what a
	// malformed record can make the cache and a facts store keep.
	maxRecordAliases = 64

	// maxAliasLookups caps OSV alias requests per advisory. One OSV CVE record
	// can list over 150 cross-references, and only v.Aliases is walked, but a
	// hostile or malformed alias list must still not fan out unbounded.
	maxAliasLookups = 4

	// DefaultEnrichBudget is the default overall time one VulnEnricher (one
	// scan) may spend waiting on NVD pacing and retry backoff. When the next
	// NVD request cannot start before the budget ends, that lookup and the
	// remaining ones fail at once, without waiting, as a rate-limit failure.
	DefaultEnrichBudget = 3 * time.Minute

	// NVD allows 5 requests per rolling 30 s without a key and 50 with one.
	// The spacings sit just above 30s/5 and 30s/50 so a steady stream stays
	// under the limit.
	nvdSpacingKeyless = 6200 * time.Millisecond
	nvdSpacingKeyed   = 700 * time.Millisecond

	nvdMaxRetries    = 3
	nvdBackoffBase   = 5 * time.Second
	nvdRetryAfterCap = 60 * time.Second
)

// vulnIDPattern enforces the allowed character set for vulnerability IDs.
// Accepted prefixes: GO, CVE, GHSA. Only alphanumerics plus [._-] are allowed
// after the prefix-separator, which prevents path traversal and shell injection.
var vulnIDPattern = regexp.MustCompile(`^(GO|CVE|GHSA)-[A-Za-z0-9._-]+$`)

// VulnEnricherOptions controls construction of a VulnEnricher.
type VulnEnricherOptions struct {
	// GitHubToken is forwarded as a Bearer token to api.github.com only.
	// Empty means unauthenticated (OSV does not require auth; GHSA fallback
	// still works but is rate-limited).
	GitHubToken string

	// NVDAPIKey is sent as the "apiKey" header to services.nvd.nist.gov only,
	// raising NVD's rate limit. Empty means unauthenticated.
	NVDAPIKey string

	// CacheDir overrides the on-disk cache location. Intended for tests.
	// When empty, the enricher resolves the path via os.UserCacheDir() with
	// a TempDir() fallback.
	CacheDir string

	// EnrichBudget caps the time spent waiting on NVD pacing and retries over
	// the enricher's lifetime (one scan). Zero means DefaultEnrichBudget.
	EnrichBudget time.Duration

	// nvdPacer overrides the process-wide NVD pacer. Tests inject one with a
	// fake clock so nothing sleeps.
	nvdPacer *nvdPacer

	// clockFn is the time source for TTL checks. Defaults to time.Now.
	// Tests inject a fake to advance the clock without sleeping.
	clockFn func() time.Time
}

// VulnEnricher enriches Vulnerability records whose severity is UNKNOWN by
// querying OSV.dev and, when necessary, the GitHub Advisory API.
//
// Results are cached on disk for 24 hours to avoid hammering the APIs on
// repeated scans of the same project.
type VulnEnricher struct {
	client   *Client
	opts     VulnEnricherOptions
	cacheDir string
	now      func() time.Time

	// nvdKeyRejected is set when NVD rejected the API key, or the key cannot
	// be sent as a header value; the rest of the scan queries NVD
	// unauthenticated, as if no key had been given.
	nvdKeyRejected atomic.Bool

	pacer  *nvdPacer
	budget time.Duration
	// deadline is set on the first NVD request: that moment plus budget.
	deadlineMu sync.Mutex
	deadline   time.Time
}

// NewVulnEnricher creates a new VulnEnricher. The returned enricher is safe
// for concurrent use by multiple goroutines.
func NewVulnEnricher(opts VulnEnricherOptions) *VulnEnricher {
	now := opts.clockFn
	if now == nil {
		now = time.Now
	}
	opts.NVDAPIKey = strings.TrimSpace(opts.NVDAPIKey)

	e := &VulnEnricher{
		client: NewClient(ClientOptions{Timeout: 10 * time.Second}),
		opts:   opts,
		now:    now,
		pacer:  opts.nvdPacer,
		budget: opts.EnrichBudget,
	}
	if e.pacer == nil {
		e.pacer = processNVDPacer
	}
	if e.budget <= 0 {
		e.budget = DefaultEnrichBudget
	}
	e.cacheDir = e.resolveCache(opts.CacheDir)
	return e
}

// resolveCache returns the effective cache directory path and, if forced to use
// the TempDir fallback, records a warning (deferred to the Enrich call site via
// the returned warnings slice). The dir is created lazily on first write.
func (e *VulnEnricher) resolveCache(override string) string {
	if override != "" {
		return override
	}
	base, err := os.UserCacheDir()
	if err == nil {
		return filepath.Join(base, cacheSubDir)
	}
	return filepath.Join(os.TempDir(), cacheFallbackBase)
}

// usingFallbackCache reports whether the enricher is using the TempDir-based
// fallback cache (i.e., os.UserCacheDir() was unavailable at construction time).
func (e *VulnEnricher) usingFallbackCache() bool {
	if e.opts.CacheDir != "" {
		return false
	}
	base, err := os.UserCacheDir()
	if err != nil {
		return true
	}
	return e.cacheDir == filepath.Join(os.TempDir(), cacheFallbackBase) &&
		e.cacheDir != filepath.Join(base, cacheSubDir)
}

// Enrich attempts to resolve the CVSS severity for v if v.Severity is empty or
// "UNKNOWN". It returns any warnings generated (cache fallback, ID rejection,
// network failures). The Vulnerability is mutated in place.
func (e *VulnEnricher) Enrich(ctx context.Context, v *Vulnerability) []string {
	warnings, _ := e.enrich(ctx, v, false, false)
	return warnings
}

// AdvisoryAnswer is what LookupAdvisory found for one advisory ID.
type AdvisoryAnswer struct {
	ID string
	// Severity is CRITICAL, HIGH, MEDIUM or LOW, and empty when no source published one or the lookup failed.
	Severity string
	// Source is "osv", "nvd" or "ghsa" for a severity, "unscored" when every source answered and none published one, and
	// "none" when the lookup failed.
	Source string
	// SeverityAlias is the alias whose OSV record supplied the severity, when it was not the advisory's own record.
	SeverityAlias string
	// Record is true when OSV answered with a record of ID; Aliases are then that record's GHSA and CVE aliases (validated,
	// possibly none), never the caller's. When Record is false nothing is known of the aliases.
	Record  bool
	Aliases []string
	// PublishedAt is the publication date of the record that answered, when it gave one.
	PublishedAt *time.Time
	// Failed is true when the lookup did not give an answer: a source did not answer, OSV has no record of ID, or the ID
	// is malformed. Errors then says why, in the words of Vulnerability.EnrichmentErrors.
	Failed bool
	Errors []string
	// Cached is true when the answer came from the disk cache: no request was made.
	Cached bool
	// FetchedAt is when the answer was looked up: the time of the request, or, for an answer from the disk cache, the time
	// of the lookup that wrote the cache entry. Zero for a malformed ID.
	FetchedAt time.Time
}

// CVE is the CVE ID the known-exploited and EPSS catalogs are read by: the ID itself when it is a CVE, otherwise the first
// CVE alias of OSV's record. Empty when there is none.
func (a *AdvisoryAnswer) CVE() string {
	return CVEAlias(&Vulnerability{ID: a.ID, Aliases: a.Aliases})
}

// ValidVulnID reports whether id is an advisory ID a lookup may be made for: GO-, CVE- or GHSA- followed by letters, digits
// and ".-_", at most 100 characters.
func ValidVulnID(id string) bool { return validateVulnID(id) }

// LookupAdvisory looks up the severity of the advisory with the given ID, in the same order and with the same cache as
// Enrich, but from the ID alone: the aliases it follows (GHSA and CVE records on OSV, then NVD and GitHub by CVE) are those
// of OSV's own record of the ID, so whoever asks cannot choose what is looked up, or later stored, under the ID. Unlike
// Enrich, a 404 on the ID's own OSV record is a failed lookup: with no record there is nothing to follow, and an invented ID
// must not read as an advisory nobody has scored. A malformed ID is a failed lookup and makes no request.
func (e *VulnEnricher) LookupAdvisory(ctx context.Context, id string) (a AdvisoryAnswer, warnings []string) {
	v := Vulnerability{ID: id, Severity: "UNKNOWN"}
	warnings, out := e.enrich(ctx, &v, true, false)
	return answerOf(id, &v, out), warnings
}

// CachedAdvisory is LookupAdvisory's answer when the disk cache has one, with the same rules, and makes no request. ok is false
// when the cache has no fresh entry for id (or id is malformed).
func (e *VulnEnricher) CachedAdvisory(id string) (a AdvisoryAnswer, ok bool) {
	v := Vulnerability{ID: id, Severity: "UNKNOWN"}
	_, out := e.enrich(context.Background(), &v, true, true)
	if !out.cached {
		return a, false
	}
	return answerOf(id, &v, out), true
}

// answerOf is the AdvisoryAnswer for the state enrich left on v.
func answerOf(id string, v *Vulnerability, out enrichOutcome) (a AdvisoryAnswer) {
	a = AdvisoryAnswer{ID: id, Record: out.record, Aliases: v.Aliases, PublishedAt: v.PublishedAt, SeverityAlias: v.SeverityAlias,
		Cached: out.cached, FetchedAt: out.fetchedAt}
	switch {
	case !v.EnrichmentAttempted:
		a.Failed, a.Source = true, "none"
		a.Errors = []string{"severity lookup refused the malformed ID " + strconv.Quote(id)}
	case v.EnrichmentFailed:
		a.Failed, a.Source, a.Errors = true, "none", v.EnrichmentErrors
	case v.SeveritySource == "unscored":
		a.Source = "unscored"
	default:
		a.Severity, a.Source = v.Severity, v.SeveritySource
	}
	return a
}

// sourceNoRecord and sourceOtherRecord are the cache entry's Source when LookupAdvisory found no OSV record of the ID, or a
// record of another ID. Only lookups by ID write them, into their own cache file.
const (
	sourceNoRecord    = "no_record"
	sourceOtherRecord = "other_record"
)

// noRecordReason is the failure reason of a lookup whose ID OSV has no record of, otherRecordReason that of one whose OSV
// answer is the record of another ID, and osvNoAnswerReason that of one whose OSV record could not be read.
const (
	noRecordReason    = "OSV has no record of the advisory"
	otherRecordReason = "OSV answered with the record of another advisory"
	osvNoAnswerReason = "OSV did not answer"
)

// failLookup marks v's severity lookup as failed for the reason and returns the message for the warnings.
func failLookup(v *Vulnerability, rateLimited bool, reason string) string {
	markEnrichmentFailed(v)
	msg := failureMessage(v.ID, rateLimited, reason)
	v.EnrichmentErrors = []string{msg}
	return msg
}

// isAnswer reports whether a cache entry holds an answer (a severity or "unscored") rather than a failure.
func isAnswer(r *enrichResult) bool {
	return r.Severity != "" || r.Source == "unscored"
}

// enrichOutcome is what enrich tells LookupAdvisory besides the warnings: whether the answer came from the cache (no request
// was made) and whether OSV had a record of the ID.
type enrichOutcome struct {
	cached, record bool
	fetchedAt      time.Time // when the answer was looked up (the cache entry's time on a hit)
}

// enrich is Enrich. With idOnly, v's own aliases are ignored and those of OSV's record of v.ID are used (and set on v), and a
// 404 on that record, or a record of another ID, is a failed lookup. With cacheOnly it stops after the cache: out.cached says
// whether it had an answer.
func (e *VulnEnricher) enrich(ctx context.Context, v *Vulnerability, idOnly, cacheOnly bool) (warnings []string, out enrichOutcome) {
	if idOnly {
		v.Aliases = nil
	}

	if e.usingFallbackCache() {
		warnings = append(warnings,
			fmt.Sprintf("vuln enrichment: os.UserCacheDir() unavailable; using TempDir fallback cache at %s", e.cacheDir),
		)
	}

	// Only enrich when severity is absent or UNKNOWN.
	if v.Severity != "" && v.Severity != "UNKNOWN" {
		return warnings, out
	}

	if !validateVulnID(v.ID) {
		warnings = append(warnings,
			fmt.Sprintf("vuln enrichment: rejected malformed ID %q; severity remains UNKNOWN", v.ID),
		)
		return warnings, out
	}

	v.EnrichmentAttempted = true

	// Try the cache first. A lookup by ID has its own cache file, so it never reads an answer that rested on aliases the
	// caller supplied, and it never changes what Enrich reads.
	if cached, at, ok := e.loadCache(v.ID, idOnly); ok {
		out.cached, out.fetchedAt = true, at
		if idOnly && cached != nil {
			v.Aliases, out.record = cached.Aliases, cached.OSVRecord
		}
		switch {
		case idOnly && cached != nil && cached.Source == sourceNoRecord:
			warnings = append(warnings, failLookup(v, false, noRecordReason))
		case idOnly && cached != nil && (cached.Source == sourceOtherRecord || (isAnswer(cached) && (!cached.OSVRecord || cached.RecordID != v.ID))):
			// An answer is served only when it came from OSV's record of exactly this ID.
			v.Aliases, out.record = nil, false
			warnings = append(warnings, failLookup(v, false, otherRecordReason))
		case cached != nil && cached.Source == "unscored":
			// Checked before the failure test: an unscored entry has an empty
			// Severity and would otherwise be misread as a cached failure.
			markUnscored(v)
			warnings = append(warnings, unscoredMessage(v.ID))
		case cached == nil || cached.Source == "none" || cached.Severity == "":
			// Cached failure — restore failure state identically to the live path.
			markEnrichmentFailed(v)
			msg := failureMessage(v.ID, cached != nil && cached.RateLimited, "")
			if cached != nil {
				msg = failureMessage(v.ID, cached.RateLimited, cached.FailReason)
			}
			if len(v.EnrichmentErrors) == 0 {
				v.EnrichmentErrors = []string{msg}
			}
			warnings = append(warnings, msg)
		default:
			e.applyEnrichResult(v, cached)
		}
		return warnings, out
	}
	if cacheOnly {
		return warnings, out
	}
	out.fetchedAt = e.now()

	// allAnswered records whether every source consulted answered
	// authoritatively: OSV with 200 or 404, NVD and GitHub with 200. Only then
	// can "no severity found" be reported as unscored rather than as a lookup
	// failure. A 429 or 403 from any tier means a published severity may have
	// been missed, so it stays a failure.
	allAnswered := true

	// OSV lookup.
	osvResult, ok, osvWarns := e.fetchOSV(ctx, v.ID)
	warnings = append(warnings, osvWarns...)
	if !ok {
		allAnswered = false
	}
	// Every cache entry keeps the aliases of OSV's own record, whichever tier answered, so a cache hit has them too.
	var osvAliases []string
	if osvResult != nil {
		osvAliases = osvResult.Aliases
	}
	// OSV answered 404 on the advisory's own record.
	noRecord := ok && osvResult == nil
	recordID := ""
	if osvResult != nil {
		recordID = osvResult.RecordID
	}
	out.record = osvResult != nil
	if idOnly {
		v.Aliases = osvAliases
	}
	save := func(r *enrichResult) {
		c := *r
		if idOnly {
			c.Aliases, c.OSVRecord, c.RecordID = osvAliases, osvResult != nil, recordID
		} else {
			// Enrich's entries are as they were before the lookups by ID
			c.Aliases, c.OSVRecord, c.RecordID = nil, false, ""
		}
		e.saveCache(v.ID, &c, idOnly)
	}
	if idOnly && noRecord {
		save(&enrichResult{Source: sourceNoRecord, FailReason: noRecordReason})
		return append(warnings, failLookup(v, false, noRecordReason)), out
	}
	if idOnly && osvResult == nil {
		// OSV did not answer: without the ID's own record there are no aliases to follow, and an answer from NVD by the ID
		// itself would rest on no record of it (and be refused when read back from the cache). A failed lookup, cached like
		// any other failure unless its context ended.
		if ctx.Err() == nil {
			save(&enrichResult{Source: "none", FailReason: osvNoAnswerReason})
		}
		return append(warnings, failLookup(v, false, osvNoAnswerReason)), out
	}
	if idOnly && osvResult != nil && recordID != v.ID {
		// A record of another advisory is not this one's answer: a failed lookup, cached for a day (see loadCache).
		v.Aliases, out.record = nil, false
		e.saveCache(v.ID, &enrichResult{Source: sourceOtherRecord, FailReason: otherRecordReason, RecordID: recordID}, true)
		return append(warnings, failLookup(v, false, otherRecordReason)), out
	}

	if osvResult != nil && osvResult.Severity != "" {
		save(osvResult)
		e.applyEnrichResult(v, osvResult)
		return warnings, out
	}

	// OSV alias records (GHSA first, then CVE) before NVD and GitHub.
	aliasResult, aliasOK, aliasWarns := e.lookupAliases(ctx, v)
	warnings = append(warnings, aliasWarns...)
	if !aliasOK {
		allAnswered = false
	}
	if aliasResult != nil {
		// The primary record's dates are kept: alias hits carry only a tier.
		if osvResult != nil {
			aliasResult.PublishedAt = osvResult.PublishedAt
			aliasResult.ModifiedAt = osvResult.ModifiedAt
		}
		save(aliasResult)
		e.applyEnrichResult(v, aliasResult)
		return warnings, out
	}

	// Find a CVE alias for NVD and GitHub Advisory lookups.
	// The ID itself may be a CVE (govulncheck sometimes uses CVE as primary ID),
	// or a CVE alias may appear in v.Aliases (always present for Go advisories).
	cveID := ""
	if strings.HasPrefix(v.ID, "CVE-") {
		cveID = v.ID
	} else {
		for _, alias := range v.Aliases {
			if strings.HasPrefix(alias, "CVE-") && validateVulnID(alias) {
				cveID = alias
				break
			}
		}
	}

	var nvdFail *nvdFailure
	if cveID != "" {
		// NVD lookup (canonical CVSS authority for CVEs).
		// fetchNVD and fetchGHSAByCVE return nil on failure and a non-nil
		// (possibly empty) result when the API answered.
		nvdResult, fail, nvdWarns := e.fetchNVD(ctx, cveID)
		nvdFail = fail
		warnings = append(warnings, nvdWarns...)
		if nvdResult == nil {
			allAnswered = false
		}

		if nvdResult != nil && nvdResult.Severity != "" {
			save(nvdResult)
			e.applyEnrichResult(v, nvdResult)
			return warnings, out
		}

		// GitHub Advisory lookup by CVE ID (?cve_id= endpoint).
		// Covers advisories that have no GHSA alias yet (fresh GO-2026-xxxx).
		ghsaResult, ghsaWarns := e.fetchGHSAByCVE(ctx, cveID)
		warnings = append(warnings, ghsaWarns...)
		if ghsaResult == nil {
			allAnswered = false
		}

		if ghsaResult != nil && ghsaResult.Severity != "" {
			save(ghsaResult)
			e.applyEnrichResult(v, ghsaResult)
			return warnings, out
		}
	}

	// No tier produced a severity. When every source consulted answered, no
	// severity is published anywhere we look: report it as unscored.
	if allAnswered {
		save(&enrichResult{Source: "unscored"})
		markUnscored(v)
		warnings = append(warnings, unscoredMessage(v.ID))
		return warnings, out
	}

	// A lookup failed — cache the failure for 1h so transient outages don't
	// hammer three APIs on every scan, and apply the failure state to the vuln.
	// A lookup cut off by its context (the caller's deadline) is not cached:
	// the sources did not fail, and the next lookup asks again.
	failureResult := &enrichResult{Source: "none"}
	reason := ""
	if nvdFail != nil {
		failureResult.RateLimited = nvdFail.rateLimited
		failureResult.FailReason = nvdFail.reason
		reason = nvdFail.reason
	}
	if ctx.Err() == nil {
		save(failureResult)
	}
	warnings = append(warnings, failLookup(v, failureResult.RateLimited, reason))
	return warnings, out
}

// aliasCandidates returns the aliases of v to look up on OSV: GHSA-* first,
// then CVE-*, each group sorted ascending, skipping v.ID itself, duplicates
// and malformed IDs, capped at maxAliasLookups. When v has a CVE alias, one
// slot is kept for it, so many GHSA aliases cannot crowd out the CVE record
// and its CVSS vector.
func aliasCandidates(v *Vulnerability) []string {
	group := func(prefix string) []string {
		var g []string
		for _, a := range v.Aliases {
			if !strings.HasPrefix(a, prefix) || a == v.ID || !validateVulnID(a) || slices.Contains(g, a) {
				continue
			}
			g = append(g, a)
		}
		sort.Strings(g)
		return g
	}
	ghsas, cves := group("GHSA-"), group("CVE-")
	if len(cves) > 0 && len(ghsas) > maxAliasLookups-1 {
		ghsas = ghsas[:maxAliasLookups-1]
	}
	out := slices.Concat(ghsas, cves)
	if len(out) > maxAliasLookups {
		out = out[:maxAliasLookups]
	}
	return out
}

// lookupAliases reads the OSV records of v's GHSA and CVE aliases, in that
// order, and returns the first severity found. allOK is false when any
// alias fetch failed (error, non-200/404 status, or parse error); a 404 or a
// cache hit counts as OK. Warnings are emitted for failures only, since a 404
// on an alias is the normal "no record" answer.
func (e *VulnEnricher) lookupAliases(ctx context.Context, v *Vulnerability) (res *enrichResult, allOK bool, warnings []string) {
	allOK = true
	for _, alias := range aliasCandidates(v) {
		if sev, hit := e.loadAliasCache(alias); hit {
			if sev != "" {
				return &enrichResult{Severity: sev, Source: "osv", SeverityAlias: alias}, allOK, warnings
			}
			continue
		}

		r, ok, w := e.fetchOSV(ctx, alias)
		if !ok {
			allOK = false
			warnings = append(warnings, w...)
			continue
		}
		sev := ""
		if r != nil {
			sev = r.Severity
		}
		e.saveAliasCache(alias, sev)
		if sev != "" {
			return &enrichResult{Severity: sev, Source: "osv", SeverityAlias: alias}, allOK, warnings
		}
	}
	return nil, allOK, warnings
}

// failureMessage is the per-advisory warning and EnrichmentErrors entry for a
// failed lookup. A failure caused by NVD rate limiting gets its own prefix, so
// the collapsed summary can tell the user what to do about it; any other
// failure keeps the generic prefix. reason, when set, names the cause.
func failureMessage(id string, rateLimited bool, reason string) string {
	prefix := severityLookupFailedPrefix
	if rateLimited {
		prefix = severityRateLimitedPrefix
	}
	msg := prefix + id + "; severity remains UNKNOWN"
	if reason != "" {
		msg += " (" + reason + ")"
	}
	return msg
}

// unscoredMessage is the per-advisory warning for an unscored advisory.
func unscoredMessage(id string) string {
	return severityUnscoredPrefix + id + "; severity not yet published"
}

// markUnscored sets the state for an advisory for which every source consulted
// answered but none has published a severity. It is deliberately not a
// failure: EnrichmentFailed stays false and EnrichmentErrors stays empty.
// Centralised so the live path and the cached path apply identical state.
func markUnscored(v *Vulnerability) {
	v.EnrichmentFailed = false
	v.SeveritySource = "unscored"
}

// markEnrichmentFailed sets the failure state on v. Centralising this ensures
// the live path and the cached-failure path apply identical state.
func markEnrichmentFailed(v *Vulnerability) {
	v.EnrichmentFailed = true
	v.SeveritySource = "none"
}

// enrichResult holds the data extracted from OSV, NVD, or GitHub Advisory responses.
type enrichResult struct {
	Severity string `json:"severity"`
	Source   string `json:"source,omitempty"` // "osv", "nvd", "ghsa", "none" (failed) or "unscored"
	// RateLimited and FailReason describe a failed lookup (Source "none"):
	// whether NVD rate limiting caused it, and the cause in words.
	RateLimited bool   `json:"rate_limited,omitempty"`
	FailReason  string `json:"fail_reason,omitempty"`
	// SeverityAlias is the alias ID whose OSV record supplied the severity.
	SeverityAlias string     `json:"severity_alias,omitempty"`
	PublishedAt   *time.Time `json:"published_at,omitempty"`
	ModifiedAt    *time.Time `json:"modified_at,omitempty"`
	// Aliases are those of OSV's own record of the advisory's ID (see recordAliases), and OSVRecord says OSV answered with
	// that record. Only the entries of a lookup by ID carry them.
	Aliases   []string `json:"aliases,omitempty"`
	OSVRecord bool     `json:"osv_record,omitempty"`
	// RecordID is the id OSV's record of the advisory gives itself; LookupAdvisory does not use a record of another ID.
	RecordID string `json:"record_id,omitempty"`
}

// applyEnrichResult copies enrichResult fields into v. DaysUnpatched is
// computed from e.now() rather than time.Now so it uses the same clock as the
// cache TTL check (deterministic under injected fakes — required by the
// scan-start determinism invariant in commit a5bcce1).
func (e *VulnEnricher) applyEnrichResult(v *Vulnerability, r *enrichResult) {
	if r.Severity != "" {
		v.Severity = r.Severity
	}
	if r.Source != "" {
		v.SeveritySource = r.Source
	}
	if r.SeverityAlias != "" {
		v.SeverityAlias = r.SeverityAlias
	}
	if r.PublishedAt != nil && v.PublishedAt == nil {
		v.PublishedAt = r.PublishedAt
	}
	// FixPublishedAt is approximated from the advisory's publication date
	// (OSV/GHSA `published`), NOT the actual fix release timestamp. The OSV
	// schema records the fixed version (`affected[].ranges[].events[fixed]`)
	// but not when that version shipped; deriving the real fix-publication
	// time would require a separate module-proxy `@v/<ver>.info` lookup per
	// CVE. For most CVEs the advisory is published close to the fix release,
	// so the proxy is within days — acceptable for the day-quantized
	// thresholds in lowFixAgeFloor (30/180/365). Renaming the field would
	// break downstream JSON consumers; the misnomer is preserved with this
	// docstring acting as the authoritative caveat.
	if v.FixedVersion != "" && r.PublishedAt != nil && v.FixPublishedAt == nil {
		v.FixPublishedAt = r.PublishedAt
		days := int(e.now().Sub(*r.PublishedAt).Hours() / 24)
		if days < 0 {
			days = 0
		}
		v.DaysUnpatched = days
	}
}

// validateVulnID returns true when id matches the allowed pattern AND its
// length is ≤ 100 characters. Both checks are required; the length cap
// bounds URL size even for IDs that pass the charset test.
func validateVulnID(id string) bool {
	if len(id) > 100 {
		return false
	}
	return vulnIDPattern.MatchString(id)
}

// osvResponse is a partial decode of the OSV API vulnerability object.
// Only fields needed for severity enrichment are captured.
type osvResponse struct {
	ID        string   `json:"id"`
	Aliases   []string `json:"aliases"`
	Published string   `json:"published"`
	Modified  string   `json:"modified"`
	// severity is an array of CVSS entries in the OSV schema v1.3+
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	// database_specific carries severity in the Go vuln DB schema.
	DatabaseSpecific *struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
}

// severityTier resolves the severity tier of an OSV record: the Go vuln DB's
// database_specific.severity first, then the first scorable CVSS v3 vector.
// Empty when the record publishes neither.
func (o *osvResponse) severityTier() string {
	// Prefer database_specific.severity (Go vuln DB convention).
	if o.DatabaseSpecific != nil && o.DatabaseSpecific.Severity != "" {
		if tier := cvssStringToTier(o.DatabaseSpecific.Severity); tier != "" {
			return tier
		}
	}

	// Fall through to severity[].score if database_specific didn't have it.
	for _, s := range o.Severity {
		// Only CVSS v3 is scored. v4 and v2 entries are skipped so they
		// never reach the parser, and a 0.0 score ("None") is not a tier.
		if s.Type != "CVSS_V3" || strings.HasPrefix(s.Score, "CVSS:4") || strings.HasPrefix(s.Score, "AV:") {
			continue
		}
		if score, parsed := parseCVSSScore(s.Score); parsed && score > 0 {
			return cvssScoreToTier(score)
		}
	}
	return ""
}

// fetchOSV queries https://api.osv.dev/v1/vulns/{id} and returns an
// enrichResult. ok is true when OSV answered authoritatively: HTTP 200 with a
// parseable body, or HTTP 404 (no such record, result nil). ok is false on a
// transport error, any other status, or a parse failure; the result is then
// nil and the caller falls back to the next tier without hard-erroring.
func (e *VulnEnricher) fetchOSV(ctx context.Context, id string) (result *enrichResult, ok bool, warnings []string) {
	url := "https://api.osv.dev/v1/vulns/" + id
	body, resp, err := e.client.Get(ctx, url, GetOptions{
		Host:     osvHost,
		MaxBytes: enrichMaxBytes,
		Accept:   "application/json",
		Purpose:  "vulnenrich:osv",
	})

	if err != nil {
		warnings = append(warnings, fmt.Sprintf("vuln enrichment: OSV fetch error for %s: %v", id, err))
		return nil, false, warnings
	}
	if resp.StatusCode != 200 {
		warnings = append(warnings, fmt.Sprintf("vuln enrichment: OSV returned HTTP %d for %s", resp.StatusCode, id))
		return nil, resp.StatusCode == 404, warnings
	}

	var osv osvResponse
	if err := json.Unmarshal(body, &osv); err != nil {
		warnings = append(warnings, fmt.Sprintf("vuln enrichment: OSV JSON parse error for %s: %v", id, err))
		return nil, false, warnings
	}

	result = &enrichResult{Severity: osv.severityTier(), Aliases: recordAliases(id, osv.Aliases), RecordID: osv.ID}

	if osv.Published != "" {
		if t, err := time.Parse(time.RFC3339, osv.Published); err == nil {
			result.PublishedAt = &t
		}
	}
	if osv.Modified != "" {
		if t, err := time.Parse(time.RFC3339, osv.Modified); err == nil {
			result.ModifiedAt = &t
		}
	}

	result.Source = "osv"
	return result, true, warnings
}

// recordAliases is the GHSA and CVE aliases of an OSV record of id: validated, without id itself or duplicates, sorted, at
// most maxRecordAliases.
func recordAliases(id string, aliases []string) []string {
	var out []string
	for _, a := range aliases {
		if a == id || !validateVulnID(a) || (!strings.HasPrefix(a, "GHSA-") && !strings.HasPrefix(a, "CVE-")) || slices.Contains(out, a) {
			continue
		}
		out = append(out, a)
	}
	sort.Strings(out)
	if len(out) > maxRecordAliases {
		out = out[:maxRecordAliases]
	}
	return out
}

// ghsaResponse is a partial decode of a single GitHub Advisory API record.
type ghsaResponse struct {
	GHSAID string `json:"ghsa_id"`
	CVSSV3 *struct {
		Score float64 `json:"score"`
	} `json:"cvss"`
	Severity    string `json:"severity"` // low/medium/high/critical
	PublishedAt string `json:"published_at"`
	UpdatedAt   string `json:"updated_at"`
}

// nvdRejectsKey reports whether resp says the API key is bad. NVD answers an
// invalid key with HTTP 404 and the header "message: Invalid apiKey."; 401 is
// taken as a rejection too. A 403 or a bare 404 is not: a 403 can come from
// NVD's CDN under load, and dropping a valid key then would cost the higher
// rate limit exactly when it is needed.
func nvdRejectsKey(resp *http.Response) bool {
	if resp.StatusCode == http.StatusUnauthorized {
		return true
	}
	return strings.Contains(strings.ToLower(resp.Header.Get("message")), "invalid apikey")
}

// validHeaderValue reports whether s can be sent as an HTTP header value:
// net/http rejects control characters other than horizontal tab.
func validHeaderValue(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool {
		return (r < 0x20 && r != '\t') || r == 0x7f
	})
}

// fetchGHSAByCVE queries https://api.github.com/advisories?cve_id=<cveID> and
// returns an enrichResult from the first matching advisory. Returns
// (&enrichResult{}, nil) when no advisory is found (empty array response).
// The GitHub token is injected by the httpclient RoundTripper after host-pin
// validation — not passed in the URL.
func (e *VulnEnricher) fetchGHSAByCVE(ctx context.Context, cveID string) (result *enrichResult, warnings []string) {
	url := "https://api.github.com/advisories?cve_id=" + cveID

	authHeader := ""
	if e.opts.GitHubToken != "" {
		authHeader = "Bearer " + e.opts.GitHubToken
	}

	body, resp, err := e.client.Get(ctx, url, GetOptions{
		Host:       ghsaHost,
		MaxBytes:   enrichMaxBytes,
		AuthHeader: authHeader,
		Accept:     "application/vnd.github+json",
		Purpose:    "vulnenrich:ghsa",
	})
	if err != nil {
		warnings = append(warnings, fmt.Sprintf("vuln enrichment: GitHub Advisory fetch error for %s: %v", cveID, err))
		return nil, warnings
	}
	if resp.StatusCode != 200 {
		warnings = append(warnings, fmt.Sprintf("vuln enrichment: GitHub Advisory returned HTTP %d for %s", resp.StatusCode, cveID))
		return nil, warnings
	}

	var advisories []ghsaResponse
	if err := json.Unmarshal(body, &advisories); err != nil {
		warnings = append(warnings, fmt.Sprintf("vuln enrichment: GitHub Advisory JSON parse error for %s: %v", cveID, err))
		return nil, warnings
	}
	if len(advisories) == 0 {
		return &enrichResult{}, nil
	}

	ghsa := advisories[0]
	result = &enrichResult{}

	// Prefer numeric CVSS score for precision.
	if ghsa.CVSSV3 != nil && ghsa.CVSSV3.Score > 0 {
		result.Severity = cvssScoreToTier(ghsa.CVSSV3.Score)
	} else if ghsa.Severity != "" {
		result.Severity = strings.ToUpper(ghsa.Severity)
	}

	if ghsa.PublishedAt != "" {
		if t, err := time.Parse(time.RFC3339, ghsa.PublishedAt); err == nil {
			result.PublishedAt = &t
		}
	}

	result.Source = "ghsa"
	return result, warnings
}

// cvssStringToTier maps the Go vuln DB text severity labels to canonical tiers.
// The Go vuln DB uses text labels (HIGH, MEDIUM, etc.) rather than numeric CVSS.
func cvssStringToTier(s string) string {
	switch strings.ToUpper(s) {
	case "CRITICAL":
		return "CRITICAL"
	case "HIGH":
		return "HIGH"
	case "MEDIUM", "MODERATE":
		return "MEDIUM"
	case "LOW":
		return "LOW"
	default:
		return ""
	}
}

// cvssScoreToTier maps a numeric CVSS v3 base score to a severity tier per the
// CVSS v3.1 specification:
//
//	9.0–10.0  CRITICAL
//	7.0–8.9   HIGH
//	4.0–6.9   MEDIUM
//	0.1–3.9   LOW
//
// A score of 0.0 or below has no tier (CVSS "None") and returns "", the same
// as an unrecognized label in cvssStringToTier.
func cvssScoreToTier(score float64) string {
	switch {
	case score <= 0:
		return ""
	case score >= 9.0:
		return "CRITICAL"
	case score >= 7.0:
		return "HIGH"
	case score >= 4.0:
		return "MEDIUM"
	default:
		return "LOW"
	}
}

// parseCVSSScore extracts a numeric CVSS base score from the string OSV
// stores under severity[].score. OSV permits two shapes, both handled here:
//
//   - A bare base score ("7.5").
//   - A CVSS v3.0 or v3.1 vector ("CVSS:3.1/AV:N/AC:L/..."), whose base score
//     is computed by cvss3BaseScore.
//
// CVSS v2 and v4 vectors return (0, false); they are not scored.
func parseCVSSScore(s string) (float64, bool) {
	s = strings.TrimSpace(s)
	// Direct numeric value (some OSV entries use just the score).
	if score, err := strconv.ParseFloat(s, 64); err == nil {
		return score, true
	}
	return cvss3BaseScore(s)
}

// --- On-disk 24h cache ---

// vulnCacheEntry is what gets written to / read from each vulnerability cache file.
type vulnCacheEntry struct {
	Version   int           `json:"version"`
	FetchedAt time.Time     `json:"fetched_at"`
	Result    *enrichResult `json:"result"`
}

// cacheFilePath returns the path for a given vulnerability ID. A lookup by ID (byID) keeps its entries in its own file,
// whose "id-" prefix, like the alias cache's "osv-", keeps it disjoint from the per-advisory files. The ID has already
// been validated, so it only contains safe characters.
func (e *VulnEnricher) cacheFilePath(id string, byID bool) string {
	if byID {
		return filepath.Join(e.cacheDir, "id-"+id+".json")
	}
	return filepath.Join(e.cacheDir, id+".json")
}

// ensureCacheDir creates the cache directory with mode 0700 if it does not
// already exist.
func (e *VulnEnricher) ensureCacheDir() error {
	return os.MkdirAll(e.cacheDir, cacheDirMode)
}

// loadCache returns a cached enrichResult, with the time its entry was written, if one exists and is still within its
// TTL (24h for successes and for another ID's record, 1h for other failures and unscored answers). Returns
// ok false on any miss or error, including a version mismatch — which acts
// as a one-time self-healing invalidation when the on-disk shape changes.
func (e *VulnEnricher) loadCache(id string, byID bool) (res *enrichResult, fetchedAt time.Time, ok bool) {
	version := currentCacheVersion
	if byID {
		version = idCacheVersion
	}
	path := e.cacheFilePath(id, byID)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, time.Time{}, false
	}

	var entry vulnCacheEntry
	if err := json.Unmarshal(data, &entry); err != nil {
		return nil, time.Time{}, false
	}

	if entry.Version != version {
		return nil, time.Time{}, false
	}

	// Failures and unscored answers share the short TTL. Unscored is an
	// answer, but a fresh advisory's score is often published within days,
	// and rechecking hourly picks it up sooner. A lookup by ID answered with
	// the record of another ID keeps the long TTL: that does not change from
	// one hour to the next. A 404 on the ID's own record keeps the short one,
	// since OSV may not have taken a new advisory in yet.
	ttl := cacheTTL
	switch {
	case entry.Result != nil && entry.Result.Source == sourceOtherRecord:
	case entry.Result == nil || entry.Result.Source == "none" || entry.Result.Source == "unscored" || entry.Result.Severity == "":
		ttl = cacheFailTTL
		if entry.Result != nil && entry.Result.Source == "none" && entry.Result.RateLimited {
			ttl = cacheRateLimitFailTTL
		}
	}

	if e.now().Sub(entry.FetchedAt) > ttl {
		return nil, time.Time{}, false
	}

	return entry.Result, entry.FetchedAt, true
}

// saveCache persists an enrichResult to disk with writeCacheFile.
func (e *VulnEnricher) saveCache(id string, result *enrichResult, byID bool) {
	version := currentCacheVersion
	if byID {
		version = idCacheVersion
	}
	if err := e.ensureCacheDir(); err != nil {
		return
	}

	entry := vulnCacheEntry{
		Version:   version,
		FetchedAt: e.now(),
		Result:    result,
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return
	}
	e.writeCacheFile(e.cacheFilePath(id, byID), data)
}

// writeCacheFile writes data to path with mode 0600. It writes a temporary file in the cache directory and renames it, so a
// reader never sees a partial entry.
func (e *VulnEnricher) writeCacheFile(path string, data []byte) {
	tmp, err := os.CreateTemp(e.cacheDir, "tmp-*")
	if err != nil {
		return
	}
	// The temporary file is 0600 on Unix; the mode is set explicitly because cache files may contain API response data.
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return
	}
	if err := os.Chmod(tmp.Name(), cacheFileMode); err != nil {
		_ = os.Remove(tmp.Name())
		return
	}
	// A crash between the write and the rename leaves a tmp-* file behind, which is accepted.
	if err := os.Rename(tmp.Name(), path); err != nil {
		_ = os.Remove(tmp.Name())
	}
}

// --- Per-alias OSV cache ---

// aliasCacheEntry is what gets written to each alias cache file. Severity is
// empty when the alias record had no usable severity (or did not exist).
type aliasCacheEntry struct {
	Version   int       `json:"version"`
	FetchedAt time.Time `json:"fetched_at"`
	Severity  string    `json:"severity"`
}

// aliasCacheFilePath returns the cache path for an alias. The "osv-" prefix
// keeps it disjoint from the per-advisory files, whose names start with the
// GO/CVE/GHSA prefix. The alias has already passed validateVulnID.
func (e *VulnEnricher) aliasCacheFilePath(alias string) string {
	return filepath.Join(e.cacheDir, "osv-"+alias+".json")
}

// loadAliasCache returns the cached severity for an alias. hit is true for a
// fresh entry, including one with an empty severity; every entry lives for
// cacheTTL because only successful (200/404) lookups are stored.
func (e *VulnEnricher) loadAliasCache(alias string) (severity string, hit bool) {
	data, err := os.ReadFile(e.aliasCacheFilePath(alias))
	if err != nil {
		return "", false
	}
	var entry aliasCacheEntry
	if err := json.Unmarshal(data, &entry); err != nil {
		return "", false
	}
	if entry.Version != currentCacheVersion || e.now().Sub(entry.FetchedAt) > cacheTTL {
		return "", false
	}
	return entry.Severity, true
}

// saveAliasCache persists an alias lookup result with writeCacheFile.
func (e *VulnEnricher) saveAliasCache(alias, severity string) {
	if err := e.ensureCacheDir(); err != nil {
		return
	}
	data, err := json.Marshal(aliasCacheEntry{
		Version:   currentCacheVersion,
		FetchedAt: e.now(),
		Severity:  severity,
	})
	if err != nil {
		return
	}
	e.writeCacheFile(e.aliasCacheFilePath(alias), data)
}
