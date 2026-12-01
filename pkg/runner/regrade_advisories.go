package runner

import (
	"context"
	"fmt"
	"hash/maphash"
	"maps"
	"slices"
	"time"

	"github.com/unidoc/unisupply/pkg/facts"
	"github.com/unidoc/unisupply/pkg/offline"
	"github.com/unidoc/unisupply/pkg/progress"
	"github.com/unidoc/unisupply/pkg/scanner"
)

// defaultMaxAdvisoryLookups is the number of distinct advisories one grade looks up when Options.MaxAdvisoryLookups is zero
// or less.
const defaultMaxAdvisoryLookups = 200

// advisoryStageTimeout bounds the grade's advisory lookups. The enricher's own budget (scanner.DefaultEnrichBudget) bounds
// only the waiting on NVD's pacing and retries; this bounds the requests to OSV, NVD, GitHub and the catalogs too. A
// caller's deadline can make it shorter (stageTimeout). Tests shorten it.
var advisoryStageTimeout = 5 * time.Minute

// lookupStart is where a grade's pass over the sorted advisory IDs starts (taken modulo their number): a random place, so no
// fixed prefix of IDs takes the cap's slots on every grade. A hash with a new random seed gives it. Tests replace it.
var lookupStart = func() int { return int(maphash.Bytes(maphash.MakeSeed(), nil) >> 1) }

// stageTimeout is advisoryStageTimeout, or half the time left before the caller's deadline when that is earlier, so the rest
// of the grade keeps time.
func stageTimeout(ctx context.Context) time.Duration {
	d := advisoryStageTimeout
	if dl, ok := ctx.Deadline(); ok {
		if half := time.Until(dl) / 2; half < d {
			d = half
		}
	}
	return d
}

// newAdvisorySources builds the severity enricher and the EPSS and known-exploited client of one grade's advisory lookups;
// tests replace it.
var newAdvisorySources = func(githubToken, nvdAPIKey string) (*scanner.VulnEnricher, *scanner.ThreatIntelClient) {
	return scanner.NewVulnEnricher(scanner.VulnEnricherOptions{GitHubToken: githubToken, NVDAPIKey: nvdAPIKey}),
		scanner.NewThreatIntelClient(scanner.ThreatIntelOptions{})
}

// valueFrom is where a finding's severity, or its known-exploited status, comes from in a grade.
type valueFrom int

const (
	fromAnalysis valueFrom = iota // the analysis's own value, or a newer fact that applyAdvisories applies
	fromFact                      // a fresh fact, which the stage applies
	fromLookup                    // the grade's own lookup
)

// advisoryStage is the grade's own advisory lookups: for an analysis made without them (schema version 2) every finding's
// severity and known-exploited status come from a fresh fact or a lookup, and with Options.GradeAdvisoryLookups an
// analysis's failed lookups are made again. Each answer is stored as it arrives, stamped with when it was looked up.
type advisoryStage struct {
	fr      *factReader
	skipped bool // the analysis was made without the lookups
	again   bool // Options.GradeAdvisoryLookups
	limit   int  // Options.MaxAdvisoryLookups, or its default
	now     func() time.Time

	enricher *scanner.VulnEnricher
	ti       *scanner.ThreatIntelClient

	kevLoaded bool
	kev       scanner.KEVCatalog

	failed int // lookups that gave no answer, for the warning

	// set by run
	left   int               // the slots of the cap not yet taken
	cves   map[string]string // the CVE of each advisory as the grade knows it (OSV's record or the fact's aliases)
	stored map[string]bool   // the IDs whose answer the stage stored
}

// newAdvisoryStage is the stage for an analysis graded with opts. It builds the sources only when it will look anything up.
func newAdvisoryStage(an *Analysis, fr *factReader, opts *Options, githubToken string) *advisoryStage {
	s := &advisoryStage{fr: fr, skipped: an.lookupsSkipped(), again: opts.GradeAdvisoryLookups, limit: opts.MaxAdvisoryLookups, now: time.Now}
	if s.limit <= 0 {
		s.limit = defaultMaxAdvisoryLookups
	}
	if s.skipped || s.again {
		s.enricher, s.ti = newAdvisorySources(githubToken, opts.NVDAPIKey)
	}
	return s
}

// run sets the findings' severity and known-exploited status by the rules above, and EPSS for a skipped analysis, and returns
// the IDs whose answer it stored. A version 1 analysis graded without GradeAdvisoryLookups is left as it is, with no lookup
// and no store call. The cap counts the IDs that cost a lookup request: one a fresh fact answers, one answered from the
// enricher's cache (no request is made) and a malformed one take no slot, so an analysis with more advisories than the cap
// converges over grades, with or without a store. An ID past the cap is a failed lookup. The pass over the sorted IDs starts
// at a random place each grade (lookupStart), so advisories that keep failing, however many and wherever they sort, cannot
// take the slots on every grade: on each grade every advisory not yet answered is asked with a chance of at least the cap
// over the number of the analysis's advisories, and a failure takes no slot while it is cached (an hour, or a day for an ID
// OSV answers with another ID's record).
func (s *advisoryStage) run(ctx context.Context, vulns map[string][]scanner.Vulnerability) (stored map[string]bool) {
	if !s.skipped && !s.again {
		return nil
	}
	// The stage's own deadline bounds the requests to the sources (lookups, the catalog, EPSS); the facts store is read and
	// written with the caller's context, so a store that honours its context still answers past the stage's deadline.
	stageCtx, cancel := context.WithTimeout(ctx, stageTimeout(ctx))
	defer cancel()

	byID := s.collect(vulns)
	s.left, s.cves, s.stored = s.limit, map[string]string{}, map[string]bool{}
	ids := slices.Sorted(maps.Keys(byID))
	if len(ids) > 0 {
		start := lookupStart() % len(ids)
		if start < 0 {
			start += len(ids)
		}
		ids = slices.Concat(ids[start:], ids[:start])
	}
	for _, id := range ids {
		s.advise(ctx, stageCtx, id, byID[id])
	}
	if s.skipped {
		s.setEPSS(stageCtx, byID, s.cves)
	}
	if s.failed > 0 {
		noun := "advisories"
		if s.failed == 1 {
			noun = "advisory"
		}
		progress.From(ctx).Warn("the severity of %d %s could not be looked up; a later grade asks again", s.failed, noun)
	}
	return s.stored
}

// collect groups the findings by advisory ID, in the order of their modules. A skipped analysis's findings are cleared first:
// whatever such an analysis says of an advisory is not its word, as it was not looked up.
func (s *advisoryStage) collect(vulns map[string][]scanner.Vulnerability) map[string][]*scanner.Vulnerability {
	byID := map[string][]*scanner.Vulnerability{}
	for _, path := range slices.Sorted(maps.Keys(vulns)) {
		list := vulns[path]
		for i := range list {
			v := &list[i]
			if s.skipped {
				scanner.ClearAdvisoryAnswer(v)
			}
			byID[v.ID] = append(byID[v.ID], v)
		}
	}
	return byID
}

// advise sets the copies of one advisory's finding: from the fresh fact, from the catalog alone, or from a lookup, whose
// answer it stores.
func (s *advisoryStage) advise(ctx, stageCtx context.Context, id string, fs []*scanner.Vulnerability) {
	sevFs, kevFs := s.targets(fs)
	if len(sevFs) == 0 && len(kevFs) == 0 {
		return // a version 1 finding with nothing to look up: no slot
	}
	if !scanner.ValidVulnID(id) {
		setLookupFailed(sevFs, []string{"severity lookup failed for " + id + "; severity remains UNKNOWN (malformed ID)"})
		if len(sevFs) > 0 {
			s.failed++
		}
		return
	}
	fact := s.fr.advisory(ctx, id)
	if fact != nil {
		s.cves[id] = scanner.CVEAlias(&scanner.Vulnerability{ID: id, Aliases: fact.Aliases})
		if s.skipped {
			setAliases(fs, fact.Aliases)
		}
	}
	sev, kev := s.plan(len(sevFs) > 0, len(kevFs) > 0, fact)
	if sev == fromFact {
		setSeverityFromFact(sevFs, fact)
	}
	if kev == fromFact {
		setKEVFromFact(kevFs, fact)
	}
	if sev != fromLookup && kev != fromLookup {
		return
	}
	if sev != fromLookup && s.kevFromCatalog(stageCtx, id, kevFs) {
		return
	}
	ans, why := s.lookup(stageCtx, id)
	if why != nil {
		// no request, and no failure left in the enricher's cache for the next grade
		if sev == fromLookup {
			setLookupFailed(sevFs, why)
			s.failed++
		}
		return
	}
	cat := s.catalog(stageCtx)
	cve := ans.CVE()
	if ans.Record {
		s.cves[id] = cve
		if s.skipped {
			setAliases(fs, ans.Aliases)
		}
	}
	if sev == fromLookup {
		setSeverityFromAnswer(sevFs, &ans)
	}
	if kev == fromLookup && cat.Entries != nil && cve != "" {
		setKEV(kevFs, cat, cve)
	}
	if ans.Failed {
		if sev == fromLookup {
			s.failed++
		}
		return
	}
	s.store(ctx, &ans, cat, cve, fact)
}

// kevFromCatalog answers a need for the known-exploited status alone from the catalog, with no lookup, when the grade knows
// the CVE: the fact's, or, for a version 1 analysis, each finding's own CVE alias (the analysis's word, which targets
// requires). A skipped analysis's own aliases never decide it. It is false when a lookup is needed to learn the CVE.
func (s *advisoryStage) kevFromCatalog(ctx context.Context, id string, fs []*scanner.Vulnerability) bool {
	if cve := s.cves[id]; cve != "" {
		if cat := s.catalog(ctx); cat.Entries != nil {
			setKEV(fs, cat, cve)
		}
		return true
	}
	if s.skipped {
		return false
	}
	for _, v := range fs {
		if scanner.CVEAlias(v) == "" {
			return false
		}
	}
	if cat := s.catalog(ctx); cat.Entries != nil {
		for _, v := range fs {
			setKEV([]*scanner.Vulnerability{v}, cat, scanner.CVEAlias(v))
		}
	}
	return true
}

// lookup is the enricher's answer for id. An answer in its cache costs no request, so it needs no slot and is taken past the
// cap, offline and past the deadline too. Otherwise a request takes a slot of the cap, given back when the cache answered
// after all (another grade wrote it). why is the failure of a lookup that was not made (offline, past the deadline or past
// the cap), and nil when there is an answer.
func (s *advisoryStage) lookup(ctx context.Context, id string) (ans scanner.AdvisoryAnswer, why []string) {
	if ans, hit := s.enricher.CachedAdvisory(id); hit {
		return ans, nil
	}
	switch {
	case offline.Enabled() || ctx.Err() != nil:
		return ans, notLookedUp(id, false, s.limit)
	case s.left == 0:
		return ans, notLookedUp(id, true, s.limit)
	}
	s.left--
	ans, _ = s.enricher.LookupAdvisory(ctx, id)
	if ans.Cached {
		s.left++
	}
	return ans, nil
}

// targets are the copies of one advisory's finding (one a module) whose severity, and whose known-exploited status, the stage
// sets: every copy for a skipped analysis; with GradeAdvisoryLookups, the copies whose severity lookup failed and those with a
// CVE whose catalog check did not run. Any copy that needs it makes the advisory need it.
func (s *advisoryStage) targets(fs []*scanner.Vulnerability) (sev, kev []*scanner.Vulnerability) {
	if s.skipped {
		return fs, fs
	}
	for _, v := range fs {
		if v.EnrichmentFailed && knownSeverity(v.Severity) == "" {
			sev = append(sev, v)
		}
		if !v.KEVChecked && hasCVEAlias(v) {
			kev = append(kev, v)
		}
	}
	return sev, kev
}

// markPrivate clears the findings of the private modules of a skipped analysis and marks their severities as failed
// lookups: a private module is in no request and no facts store call, so its findings' severities are unknown here, never
// the analysis's word.
func (s *advisoryStage) markPrivate(vulns map[string][]scanner.Vulnerability, private *scanner.PrivateModules) {
	if !s.skipped || !private.Any() {
		return
	}
	for path, list := range vulns {
		if !private.Match(path) {
			continue
		}
		for i := range list {
			v := &list[i]
			scanner.ClearAdvisoryAnswer(v)
			setLookupFailed([]*scanner.Vulnerability{v}, []string{"severity lookup failed for " + v.ID + "; severity remains UNKNOWN (not looked up: the module is private)"})
		}
	}
}

// plan says where an advisory's severity and known-exploited status come from, when the stage sets them, given its fresh
// fact (nil when there is none). A version 1 analysis's own values and the facts newer than it were applied before the stage
// (applyAdvisories); what is left is an unscored newer fact, which applyAdvisories does not apply, or a lookup. See "Advisory
// lookups in a grade" in docs/grading.md for the table.
func (s *advisoryStage) plan(needSev, needKEV bool, fact *facts.Advisory) (sev, kev valueFrom) {
	factSev := fact != nil && (knownSeverity(fact.Severity) != "" || fact.SeveritySource == "unscored")
	// a fact whose advisory has no CVE answers the known-exploited question too: CISA's catalog lists CVEs only
	factKEV := fact != nil && (fact.KEVChecked || scanner.CVEAlias(&scanner.Vulnerability{ID: fact.ID, Aliases: fact.Aliases}) == "")
	usable := fact != nil && (s.skipped || fact.FetchedAt.After(s.fr.analysed))
	if needSev {
		sev = fromLookup
		if usable && factSev {
			sev = fromFact
		}
	}
	if needKEV {
		kev = fromLookup
		if usable && factKEV {
			kev = fromFact
		}
	}
	return sev, kev
}

// catalog is CISA's catalog, loaded once per grade. Entries is nil when there is no usable catalog.
func (s *advisoryStage) catalog(ctx context.Context) scanner.KEVCatalog {
	if !s.kevLoaded {
		s.kevLoaded = true
		var err error
		s.kev, err = s.ti.LoadKEVCatalog(ctx)
		if err != nil {
			progress.From(ctx).Warn("CISA KEV catalog unavailable; known-exploited status unchecked: %v", err)
		}
	}
	return s.kev
}

// kevStaleSince is the date of the stale catalog copy the stage used, or zero.
func (s *advisoryStage) kevStaleSince() time.Time {
	if s.kev.Stale {
		return s.kev.StaleSince
	}
	return time.Time{}
}

// store writes one answer, stamped with when it was looked up (an answer from the enricher's cache keeps the time of the
// lookup behind it, so it is not fresh for longer than that lookup), unless the store already has a fact at least as new. A
// known-exploited status the stage could not read is taken from the fact it replaces, so what could not be learned is not
// forgotten.
func (s *advisoryStage) store(ctx context.Context, ans *scanner.AdvisoryAnswer, cat scanner.KEVCatalog, cve string, old *facts.Advisory) {
	if !s.fr.active() {
		return
	}
	adv := &facts.Advisory{ID: ans.ID, Aliases: ans.Aliases, Severity: ans.Severity, SeveritySource: ans.Source,
		PublishedAt: ans.PublishedAt, FetchedAt: ans.FetchedAt.UTC()}
	if ans.FetchedAt.IsZero() {
		adv.FetchedAt = s.now().UTC()
	}
	s.stored[ans.ID] = true
	// an answer older than what the store has, fresh or not (an answer from the enricher's cache), does not replace it
	if cur, ok, err := s.fr.store.GetAdvisory(ctx, ans.ID); err == nil && ok && !cur.FetchedAt.Before(adv.FetchedAt) {
		return
	}
	switch {
	case cat.Entries != nil && cve != "":
		e, in := cat.Entries[cve]
		adv.KEVChecked, adv.InKEV, adv.KEVDateAdded = true, in, e.DateAdded
	case old != nil && old.KEVChecked:
		adv.KEVChecked, adv.InKEV, adv.KEVDateAdded = true, old.InKEV, old.KEVDateAdded
	}
	_ = s.fr.store.PutAdvisory(ctx, adv)
}

// setEPSS sets the EPSS fields of a skipped analysis's findings from FIRST's catalog (with its disk cache), by the CVE the
// grade knows for each advisory (cves). The grade does not read EPSS, so at most the first MaxAdvisoryLookups CVEs are asked
// for.
func (s *advisoryStage) setEPSS(ctx context.Context, byID map[string][]*scanner.Vulnerability, cves map[string]string) {
	if offline.Enabled() || ctx.Err() != nil {
		return
	}
	var ask []string
	for _, c := range cves {
		if c != "" && !slices.Contains(ask, c) {
			ask = append(ask, c)
		}
	}
	if len(ask) == 0 {
		return
	}
	slices.Sort(ask)
	if len(ask) > s.limit {
		ask = ask[:s.limit]
	}
	epss, err := s.ti.LookupEPSS(ctx, ask)
	if err != nil {
		progress.From(ctx).Warn("EPSS lookup incomplete; exploitation probability may be missing for some CVEs: %v", err)
	}
	for id, fs := range byID {
		e, ok := epss[cves[id]]
		if !ok {
			continue
		}
		for _, v := range fs {
			score, pct := e.Score, e.Percentile
			v.EPSSScore, v.EPSSPercentile, v.EPSSDate = &score, &pct, e.Date
		}
	}
}

// advisory is the fresh fact of an advisory, or nil.
func (fr *factReader) advisory(ctx context.Context, id string) *facts.Advisory {
	if !fr.active() {
		return nil
	}
	a, ok, err := fr.store.GetAdvisory(ctx, id)
	if err != nil || !ok || !facts.Fresh(a.FetchedAt, fr.date, fr.pol().Advisory) {
		return nil
	}
	return a
}

func setSeverityFromFact(fs []*scanner.Vulnerability, a *facts.Advisory) {
	for _, v := range fs {
		v.EnrichmentFailed, v.EnrichmentErrors = false, nil
		if sev := knownSeverity(a.Severity); sev != "" {
			v.Severity, v.SeveritySource = sev, a.SeveritySource
		} else {
			v.Severity, v.SeveritySource = "UNKNOWN", "unscored"
		}
	}
}

func setKEVFromFact(fs []*scanner.Vulnerability, a *facts.Advisory) {
	if !a.KEVChecked {
		return // no CVE: nothing to check
	}
	for _, v := range fs {
		v.KEVChecked, v.InKEV, v.KEVDateAdded = true, a.InKEV, a.KEVDateAdded
	}
}

func setSeverityFromAnswer(fs []*scanner.Vulnerability, a *scanner.AdvisoryAnswer) {
	if a.Failed {
		setLookupFailed(fs, a.Errors)
		return
	}
	for _, v := range fs {
		v.EnrichmentAttempted, v.EnrichmentFailed, v.EnrichmentErrors, v.SeverityAlias = true, false, nil, a.SeverityAlias
		if a.Source == "unscored" {
			v.Severity, v.SeveritySource = "UNKNOWN", "unscored"
		} else {
			v.Severity, v.SeveritySource = a.Severity, a.Source
		}
	}
}

func setLookupFailed(fs []*scanner.Vulnerability, errs []string) {
	for _, v := range fs {
		v.Severity, v.SeveritySource, v.SeverityAlias = "UNKNOWN", "none", ""
		v.EnrichmentAttempted, v.EnrichmentFailed, v.EnrichmentErrors = true, true, errs
	}
}

// setAliases sets the aliases of a skipped analysis's findings to those the grade knows (OSV's record or the fact), so the
// analysis's own do not decide whether a known-exploited check counts as missing.
func setAliases(fs []*scanner.Vulnerability, aliases []string) {
	for _, v := range fs {
		v.Aliases = slices.Clone(aliases)
	}
}

func setKEV(fs []*scanner.Vulnerability, cat scanner.KEVCatalog, cve string) {
	e, in := cat.Entries[cve]
	for _, v := range fs {
		v.KEVChecked, v.InKEV, v.KEVDateAdded, v.KEVRansomware, v.KEVCatalogStaleSince = true, in, e.DateAdded, e.KnownRansomwareCampaignUse, nil
		if cat.Stale {
			since := cat.StaleSince
			v.KEVCatalogStaleSince = &since
		}
	}
}

// notLookedUp is the failure of a lookup the stage did not make.
func notLookedUp(id string, capped bool, limit int) []string {
	if capped {
		return []string{fmt.Sprintf("severity lookup failed for %s; severity remains UNKNOWN (more than %d advisories to look up in one grade)", id, limit)}
	}
	return []string{"severity lookup failed for " + id + "; severity remains UNKNOWN (not looked up: offline or out of time)"}
}
