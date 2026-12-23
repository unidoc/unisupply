# Changelog

All notable changes to `unisupply` are documented here.
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

<!-- Add new entries here as they land on `development`. -->

### Breaking changes for library users

- **`pkg/netlog` is now `internal/netlog`.** It implements the CLI's `--network-log` flag and appears in no exported
  signature, so library code cannot import it any more. The flag and its output do not change. `pkg/offline` stays public;
  its documentation no longer names netlog functions.

### Improvements

#### Documentation

- **A usage guide, [`docs/guide.md`](docs/guide.md), walks through scanning and gating a Go repository.** It covers the first
  scan, reading the letter, the deciding row, the next step and Pending, fixing what a scan finds and why the letter may
  not reach A, and choosing a gate: the presets against a custom `max_grade`, `allow_pending`, the exit codes and the
  GitHub token. It states that a policy without `max_grade` lets a Pending grade pass. It also has a GitLab CI job and a
  plain-shell example that keep the JSON report when the gate fails (groundwork for #175).
- **`examples/ci-integration.yml` is rewritten for v0.10.0.** It installs a pinned release after a `SHA256SUMS` check and
  `gh release verify-asset` (the old file pinned v0.4.0 and used `go install`), passes the token only in the environment (the
  old file used `--github-token`), scans on pull requests that touch `go.mod` or `go.sum`, on pushes and on a weekly
  schedule, writes a job summary, uploads the JSON report, the SBOM and a text report, and fails last with a gate that
  also fails a Pending grade (groundwork for #175).

## [0.10.0] - 2026-12-03

Grading and robustness release. The grade follows Grading v2.1 (rules version 3): a row counts per upgrade, a fix under
14 days old does not count yet, a fix 60 days old or more adds 5, and `grade.next_step` names the upgrade that would
improve the letter most. Because of the 14-day and 60-day rules, a letter can now change on a date with no advisory
change. govulncheck runs in a child process, so a cancelled scan no longer takes the host process down, and a killed or
out-of-memory child is a retryable failure. Findings say whether their call path was checked, name the import chain of
an imported finding, and say when the called-symbols list was cut. The advisory lookups can be made at grade time
instead of analysis time. GitHub rate limits are named correctly. Building from source, or a module that requires
unisupply v0.10.0, now needs Go 1.26.11 or newer (see Security Patches), and a program that scans through the library
must call `scanner.RunVulnChildIfRequested()` first thing in `main` (see Bug Fixes).

### New Features

#### Each finding says whether its call path was checked

- **`call_path_checked`** (bool, on every finding) says whether govulncheck's called pass covered it: `true` means the tier
  is govulncheck's verdict on the call path (an `imported` finding was checked and is not called), `false` means the called
  pass was skipped (`--called-pass auto` or `never`; an `imported` finding may be called) or the finding did not come from
  govulncheck. It is in `dependencies[].vulnerabilities[]`, `stdlib_vulnerabilities[]`, `grade.rows[].findings[]` and the
  stored analysis (`--analysis-out`), so a reader that stores findings without the scan header does not have to carry
  `scan.called_pass` beside each one. It is context only and does not change the grade. In Go:
  `scanner.Vulnerability.CallPathChecked`, `grade.Finding.CallPathChecked` and `grade.FindingResult.CallPathChecked`.
- **A stored analysis made by v0.9.0** has no `call_path_checked` on its findings; `runner.Grade` marks every finding checked
  when its `scan.called_pass` is `ran` (#169).

#### The grade names the upgrade that would change the letter

- **`grade.next_step`** names the one upgrade that would improve the letter most: the module, the version to move to, the
  command (`go get golang.org/x/image@v0.43.0`; `go get toolchain@go1.24.4` for the standard library), the advisories it
  clears (graph-only ones and ones whose fix is under 14 days old included, when the same upgrade fixes them), and the
  letter after it. The letter after comes from grading again without those advisories, so it can stay D when another row
  decides. When a row decides, it is that row's upgrade, named only when it changes something (that row's own score after is
  lower, also when another row ties with it, or the grade after would be Pending); when a whole-tree rule decides, each
  candidate row is graded again and the best result is named, and only if it improves the letter (none for a checksum
  mismatch). A fix still in the grace period sets the target version. There is none for a Pending grade, an upkeep-decided
  row, or a row whose counted findings have no fix. `score_after` is left out when the grade after would be Pending. It is
  given for any letter with a deciding row. The text and PDF reports show it next to "Decided by". In Go: `grade.NextStep`
  and `grade.Result.NextStep` (#181).

#### A cut `called_symbols` list says so

- **`called_symbols_total`** (int, on a called finding next to `called_symbols`) is the number of distinct called symbols
  before the list was cut to its first 20. The list is partial when the total is larger. The text and PDF reports then
  print "Vulnerable symbols called (20 of N):". A stored analysis made before this field has no total and reads as
  complete. In Go: `scanner.Vulnerability.CalledSymbolsTotal` (#144).

#### An imported finding names the import chain

- **`import_path`** (list of package import paths, on an `imported` finding) is the shortest chain of imports from one of the
  project's own packages (the first entry) to the vulnerable package (the last), for example `example.com/app/cmd/app`,
  `github.com/some/dep`, `golang.org/x/net/html`. It is in `dependencies[].vulnerabilities[]`, `stdlib_vulnerabilities[]` and
  the stored analysis (`--analysis-out`). It comes from the production package graph (no test files) of `scan.platform`, taken
  from the `go list -deps` runs that already classify build membership. The listing is the one for the `CGO_ENABLED` setting
  the go command resolves in the project (`go env CGO_ENABLED`), which is what govulncheck scans with, so the chain does not
  run through a `//go:build cgo` file the scan did not compile. If that listing failed or listed no package, or the setting
  cannot be read, the union of the `CGO_ENABLED=0` and `=1` listings is used, and when a finding's chain comes from it a
  project note (`notes` in the JSON) says so and why.
  Equally short chains are ordered by package path, so the same tree gives the same chain, and when an advisory names several
  packages the chain leads to the nearest. It is absent with `--direct-only`, when the package listing is unavailable (for
  example `--offline` with a cold module cache), when the scan's platform is not one of the six listed targets (darwin, linux
  or windows on amd64 or arm64; for example `GOOS=freebsd`), and on a `called` or `required` finding. Like `reachability` it is
  static analysis: imports behind custom build tags and plugins are not seen. It does not change the grade, scoring or policy.
- **The text and PDF reports** print `Imported via:` where a called finding prints `Reached via:`. A chain of more than 8
  entries is cut to its first entry, `...` and its last six; the JSON keeps the whole chain. The PDF joins the entries with
  ` > `.
- **A stored analysis made by v0.9.0** has no `import_path` and grades the same. In Go: `scanner.Vulnerability.ImportPath`
  (#155).

#### The advisory lookups can be made at grade time

- **`runner.Options.SkipAdvisoryLookups`** makes `Analyse` leave out the advisory lookups: it sends no request to OSV, NVD,
  GitHub's advisory API, CISA or FIRST, and no finding carries a severity, a severity source, an enrichment state, EPSS or
  known-exploited fields. The analysis says so with `advisory_lookups: "skipped"` (`runner.AdvisoryLookupsSkipped`) and
  **`schema_version` 2** (`runner.AnalysisSchemaVersionSkippedLookups`). `runner.Grade` reads versions 1 and 2 and always looks
  a version 2 analysis's advisories up; v0.9.0 refuses it ("analyse again"). `Run` grades the analysis it makes, so with the
  option its lookups are made at grade time. In `--called-pass auto` the called pass runs more often for such an analysis, since
  its test sees no severity. It is for a caller that grades an analysis it did not make, or made earlier.
- **`runner.Options.GradeAdvisoryLookups`** makes `Grade` look up again the severities and known-exploited statuses a version 1
  analysis failed to get. **`runner.Options.MaxAdvisoryLookups`** caps the advisories of dependency and standard library
  findings one grade sends a lookup request for (zero or less means 200); a fresh fact or a cached answer takes no slot, and
  each grade starts its pass over the advisories at a random place, so a large analysis converges over grades and advisories
  that keep failing cannot starve the rest. These lookups have 5 minutes, or half the caller's remaining time. Each answer is
  written to the facts store stamped with when it was looked up, and never replaces a newer fact.
- **`runner.Options.StoreOwnLookupsOnly`** makes `Grade` write to the facts store only what it learned from a source itself: its
  advisory answers, the fix dates that are the module proxy's and the module statuses. The grade of a version 2 analysis writes
  by the same rules whatever the option says.
- **`scanner.VulnEnricher.LookupAdvisory`** looks an advisory up by its ID alone, following the aliases of OSV's own record of
  the ID; a 404 on that record, a record of another ID, or no answer from OSV is a failed lookup. Its answers
  (`scanner.AdvisoryAnswer`) are kept in their own cache files; a lookup answered with the record of another ID is cached for a day.
  **`VulnEnricher.CachedAdvisory`** gives the same answer from the cache alone, **`scanner.ValidVulnID`** says whether an ID
  may be looked up, and **`scanner.ClearAdvisoryAnswer`** removes a finding's advisory answers.
  `VulnScanOptions.SkipAdvisoryLookups` is the scanner's side of the option.
- **`grade.rows[].severity_unknown`** lists, sorted, the advisories of a row whose severity lookup failed. When one of them could
  change the letter the grade is Pending on `severity_lookup`, as before; otherwise the letter stands and the list says which
  severities it was given without. It is set with or without the new options and changes no letter or score. In Go:
  `grade.RowResult.SeverityUnknown`. See "Advisory lookups in a grade" in `docs/grading.md`.

### Improvements

#### Grading v2.1 (rules version 3)

- **A row counts per upgrade.** Among a row's called high or critical advisories, all that have a fix are one problem and each
  one without a fix is its own; each further problem adds 5. Three called highs in one module that one upgrade fixes
  are 70 (D), where they were 80 (F). The two whole-tree count rules (three called high or critical findings: F; five called or imported ones: at least D)
  now need the findings in two or more modules (#181).
- **A fix under 14 days old does not count yet.** The finding is listed with `counted: false` (a graph-only finding was the only
  one before), `response.status` `within_window` and a note with the day it starts to count, and `grade.notes` says how many
  there are. It is left out of the row score, the overdue check and every whole-tree rule, a called critical included. A
  known-exploited finding gets no grace, nor one with a CVE whose KEV status could not be checked (the catalog could not
  be loaded), and one with an unknown fix date counts (#181).
- **A fix that has been available for 60 days or more weighs 5.** A row with a counted finding whose fix is that old adds 5, once,
  after the imported cap. An imported high with an overdue fix is therefore 54, a D, where it was 49, a C: a D can now rest
  on a finding whose VEX status is `not_affected` (`vulnerable_code_not_in_execute_path`). The reason names the fix
  (`; +5: fix for GO-2026-5032 available 174 days`) (#181).
- **`rule_version` is 3.** Bands and per-finding scores are unchanged. The note "N reached findings are fixed only in versions that
  need a newer Go" now counts only counted findings. Letters now change on day 14 and day 60 after a fix with no advisory
  change: a service that grades a stored analysis again must do it on a date, not only when an advisory changes (#181).

#### The standard library section and an inherited GOVERSION

- **A `GOVERSION` inherited from the environment that differs from the project's Go now gives a scan warning** naming both
  versions. The value is kept, as before (the go command ignores `GOVERSION` in its environment, so it is usually a
  leftover in the shell), and the standard library is matched against it. govulncheck receiving the project's Go as its
  `GOVERSION` is now pinned by a test (#144).
- **The standard library section of the text and PDF reports names the Go release the advisories were matched against**
  and says whether they are graded (`--grade-stdlib`, as the row `stdlib`) or only listed. A text entry shows its severity
  and reachability like a dependency line, `GO-2026-4002 (MEDIUM) [imported] ...`, plus `[KEV]` when the advisory is on the
  CISA KEV list. The release is the scan's `go_version`; `report.TextOptions` and `report.PDFOptions` gain
  `StdlibGoVersion` (#144).

#### Dependencies

- **The workflow parser uses `go.yaml.in/yaml/v3` `v3.0.5` instead of `gopkg.in/yaml.v3` `v3.0.1`**, whose repository is
  archived. `go.yaml.in/yaml/v3` is its maintained continuation with the same API, and it was already in the binary
  through UniPDF. `gopkg.in/yaml.v3` is no longer compiled in: it stays in the module graph through logrus and unichart,
  so unisupply's own grade moves from B (archived dependency, 20) to A (archived, not compiled in, 10). Its NOTICE text is
  removed from `NOTICE` (#192).
- Upgraded `github.com/spf13/pflag` `v1.0.10` → `v1.1.0`, `golang.org/x/sys` `v0.49.0` → `v0.50.0`, `golang.org/x/mod`
  `v0.42.0` → `v0.43.0` and `golang.org/x/term` `v0.47.0` → `v0.48.0` (direct). None of these upgrades clears an
  advisory: the weekly scan of v0.9.0 reports only GO-2026-5932, in `golang.org/x/crypto` (#183, #185).

#### Documentation

- **The repository's `SECURITY.md` is removed.** Vulnerability reporting and supported versions are now covered by the
  UniDoc organization's [security policy](https://github.com/unidoc/.github/blob/master/SECURITY.md), which the README
  links to. The test that checked the README against `SECURITY.md` is removed with it (#170).

#### Behaviour changes for existing callers

- **`grade.rows[].severity_unknown`** appears in the JSON report and the grade on a row whose severity lookup failed but
  could not change the letter (see "The advisory lookups can be made at grade time").
- **`VulnEnricher.Enrich`** (and so every scan) no longer caches a failed lookup when its context has ended (cancelled or past
  its deadline): the next scan asks again instead of reading the failure for an hour. A failure from running out of the NVD
  budget (`DefaultEnrichBudget`) is still cached as before. The enricher's cache entries, the alias entries included, are
  written atomically (a temporary file renamed into place); the cache format is unchanged.
- **`Grade` drops `fix_requires_go` on a standard library finding** that an analysis or a stored fix carries: a standard
  library fix needs no Go release of its own. unisupply does not set it there itself.
- **`Grade`'s error for an unknown analysis schema** now names both versions it reads ("this unisupply reads 1 and 2:
  analyse again").

### Bug Fixes

- **`scan.platform` is now the platform the go command resolves in the project.** It came from `GOOS` and `GOARCH` in the
  environment, or the platform unisupply was built for, while govulncheck loads the packages through the go command, which
  also applies a `go env -w GOOS=...` setting and, when nothing is set, the toolchain's own platform (a darwin/amd64
  unisupply under Rosetta with an arm64 Go). `scan.platform` could then name a platform the scan did not use. It is now read
  with `go env` in the project, and the import chain (`import_path`) comes from that platform's listing; the old rule
  applies only when `go env` fails. Nothing changes when `GOOS` and `GOARCH` are set in the environment, or when neither is
  set anywhere and the Go toolchain is built for the same platform as unisupply. The resolver's `go env` call now runs
  before the listings, and it, the vulnerability scan's `go env` calls and the `go env GOVERSION` that reads the Go release
  the standard library is graded at show in `--network-log` as `NET SUBPROCESS` lines, since any of them can download the
  toolchain a go.mod names. The last one also ran without the `--offline` settings, so offline it could download that
  toolchain through the proxy; it now runs with them like the other go commands (#155).
- **An empty `GOVERSION=` in the environment no longer sends the standard library scan to the wrong Go.** govulncheck takes
  the last `GOVERSION` entry and, when it is empty, runs `go env` in the directory unisupply was started from; unisupply
  counted the empty entry as set and did not add the project's Go, so the standard-library findings could belong to a
  different Go than the project's. An empty `GOVERSION=` now counts as unset (#144).
- **A cancelled vulnerability scan no longer takes the host process down.** When the context ended while govulncheck built
  its call graph, golang.org/x/vuln dereferenced nil in a goroutine of its own, which nothing in the scanning process can
  recover, and the process died. govulncheck now runs in a child process of the same executable, so the scan returns a
  typed `*scanner.ScanError` (a crash of the child is `internal_panic`) and the host survives. The CLI does this by
  itself; a program that scans through the library must call `scanner.RunVulnChildIfRequested()` first thing in `main`.
  Without that call govulncheck stays in-process, crash included. On Linux and macOS a cancelled scan also stops the
  `go list` that govulncheck was running, which used to load packages to the end. The child does not see what the host
  set up in code, such as a replaced `http.DefaultTransport`; proxy settings in the environment apply. `--network-log`
  still shows govulncheck's requests (#174).
- **A govulncheck child killed with SIGKILL is now a retryable failure.** The out-of-memory killer, macOS memory
  pressure and `kill -9` all end the child with SIGKILL, and the scan reported it as the permanent `internal_panic`,
  which a caller that retries only transient failures never retries. The scan now fails with reason `scan_killed`
  (`scanner.ReasonScanKilled`), kind `transient`, and the warning says the child "was killed" rather than "crashed", so
  a caller can retry it with more memory or fewer scans at once. unisupply cannot tell an out-of-memory kill from any
  other SIGKILL. A child whose Go runtime could not get memory (an address-space limit, `vm.overcommit_memory=2`: a
  `fatal error:` that says so, such as "runtime: out of memory" or "pageAlloc: out of memory", status 2) fails with
  reason `out_of_memory` (`scanner.ReasonOutOfMemory`), also transient. A child that panicked keeps `internal_panic`,
  even if it was then killed or ran out of memory, and so does one that died of another signal (#182).
- **`--private-modules` no longer routes private modules around a company module proxy.** With `GONOPROXY=none`, the
  setup `go help private` documents for a proxy that also serves the private modules, the CLI appended the list and made
  it `none,acme.example`, so the go command fetched those modules from their VCS directly. On a runner that reaches
  private code only through the proxy the download failed and the scan exited 4. `GONOPROXY=none` is now left as it is; a
  `GONOPROXY` that holds a list still gets the patterns added. `GONOSUMDB` is unchanged: when set, `none` included, it
  gets the patterns, so the checksum database is not asked about the private paths (#169).
- **A GitHub secondary rate limit sent as a 403 with `Retry-After` is now reported as rate-limited.** A maintainer lookup
  that GitHub refused this way (a 403 with a `Retry-After` above zero, `X-RateLimit-Remaining` above 0) used to read as a
  plain API error; its `unavailable_reason` is now `rate_limited` where it was `github_api_error`. The rate-limit warning
  names the wait from `Retry-After`, as GitHub advises, and from `X-RateLimit-Reset` only when no requests remain or the
  response does not say how many remain (GitHub sends that header on every response, so it used to name the hourly reset
  for a one-minute limit); with requests remaining and no usable `Retry-After` it names no wait. When requests remain, a
  scan without a token is told to wait and re-run instead of to set `GITHUB_TOKEN`, since a token does not lift a
  secondary limit; that warning and the `GITHUB_TOKEN` one are each shown once, so a scan that meets both sees both
  (#145).
- **A GitHub secondary rate limit named only in the response body is now reported as rate-limited.** GitHub can send a
  secondary limit as a 403 with requests remaining and no `Retry-After`; the maintainer lookup read it as a plain API
  error. A 403 that the headers do not classify now counts as a rate limit when its body names a secondary limit (the
  message says "secondary rate limit", or `documentation_url` ends in `secondary-rate-limits`), so its `unavailable_reason`
  is `rate_limited` where it was `github_api_error`, and the warning says to wait and re-run. No wait is named: GitHub's
  guidance for this case is only "at least one minute". A 403 for missing permissions stays `github_api_error`, and a 403
  the headers already classify is unchanged (#184).
- **A scan that used a GitHub token and was rate-limited no longer says it was unauthenticated.** The warning now reads
  "GitHub API rate-limited — maintainer data unavailable for N module(s)" when GitHub rate-limited at least one module,
  instead of telling a user who set a token to set one. A scan without a token, or with one GitHub rejected (401), keeps
  the "GitHub API unauthenticated" wording. `scorer.ScoreInput` gains `GitHubAuthenticated` (the zero value keeps the old
  wording) (#145).
- **The weekly security workflow now reports this repository's CI/CD and build-file findings.** Only its policy gate ran
  with `--scan-ci`, and that output went to the run log alone, so `ci_findings` and `build_file_findings` were `null` in
  the `scan-results` artifact and the "CI/CD and build-file findings" section of the job summary and the weekly issue never
  showed. The JSON and text self-scans now pass `--scan-ci`. The grade, the exit code and the conditions that file the
  weekly issue are unchanged. A `|` in a finding's file or message (the `curl | bash` finding has one) is escaped, so it no
  longer splits the table row (#150).
- **A workflow file whose merge key holds a sequence key no longer fails the whole scan.** With `--scan-workflows` or
  `--scan-ci`, a workflow such as `on: {1: x, <<: {? [a] : b}}` made `gopkg.in/yaml.v3` `v3.0.1` panic with "hash of
  unhashable type", and the scan failed as `internal_panic` with no results, vulnerability findings included.
  `go.yaml.in/yaml/v3` `v3.0.5` returns this as a parse error, so the file is skipped with a warning and the other
  workflows are still audited (#192).

### Security Patches

- **Built with Go 1.26.11 instead of 1.26.10**, clearing GO-2026-6859 (`net/http`: an HTTP/1 server can crash from a
  race between `MaxBytesReader` and the response headers). govulncheck reported it as reachable from unisupply's HTTP
  client calls; unisupply runs no HTTP server, so it was not exploitable here. Building from source now needs Go 1.26.11
  or newer, and so does a module that requires the next unisupply release (`go get`, or a library caller of
  `pkg/runner`), since `go.mod` says `go 1.26.11`. CI tests against Go 1.26.11 and 1.27.4 (1.27.4 is the first 1.27
  release with the fix).
- Upgraded `golang.org/x/crypto` `v0.58.0` → `v0.59.0`, clearing GO-2026-5932 (the unmaintained `x/crypto/openpgp`
  packages), noted in v0.6.0 as having no upstream fix. unisupply does not import openpgp (it uses `x/crypto/ocsp`
  through UniPDF), so the finding was in the module graph only and did not affect the grade. It also moves
  `golang.org/x/sync` to `v0.25.0` and `golang.org/x/text` to `v0.44.0` (#192).

## [0.9.0] - 2026-10-29

Service release. One run now gives everything a service needs: the dependency
graph and a machine-readable scan status in the JSON, the SBOM and a storable
analysis next to the report (`--sbom-out`, `--analysis-out`), and a grade that
can be made again on a later day from the stored analysis with that day's facts
(`runner.Analyse` / `runner.Grade`). Facts can be read from gorisk's facts API,
and private modules are never sent to any outside service. govulncheck runs the
expensive call-graph pass only when it can change the letter. The letter rules
are those of v0.7.0, with two additions: private modules are not graded on
upkeep, and a later grade of a stored analysis is Pending when the call-graph
pass could now change the letter. Four behaviours change for existing callers
(see "Behaviour changes for existing callers" under Improvements). Building from
source, or a module that requires unisupply v0.9.0, now needs Go 1.26.10 or newer
(see Security Patches).

### New Features

#### Imported pass first, called pass only when it can change the letter

- **govulncheck now runs at package level first** (which vulnerable packages the code imports) and at symbol level (which
  vulnerable functions it reaches, the called pass, the expensive one) only when `grade.CalledPassCanChangeLetter` says it
  can change the letter: an imported advisory that is high or critical, known to be exploited (KEV), or has no severity yet.
  The test asks the grading rules themselves (it scores each imported finding as imported and as called, alone and under
  the whole-tree rules, and compares the bands), so it follows them if they change. The standard library's advisories do not
  count unless `Options.GradeStdlib` grades them.
- **Findings that skip the called pass are reported as imported**, with no call path. `scan.called_pass` (`ran` or
  `skipped`), `scan.called_pass_reason` (one sentence) and `scan.called_pass_mode` say so in the JSON, and the text report
  adds a line to its scan details.
- **`runner.Options.CalledPass`** (`scanner.CalledPassAuto`, the default; `CalledPassAlways`, the previous behaviour;
  `CalledPassNever`, the imported pass only) and the CLI flag **`--called-pass auto|always|never`**.
  `scanner.VulnScanOptions` has `CalledPass` and `NeedsCalledPass`; without a predicate the scanner runs the called pass on
  every scan, as before.
- **A module whose packages do not compile is no longer a failed scan when the called pass is skipped.** govulncheck's
  package level does not type-check, so a type error (two `main` functions in one package, say) shows only in the called pass.
  When nothing the code imports could change the letter, the grade is given from the imports; when the called pass is needed
  and fails, the scan fails as before. `--called-pass always` keeps the old behaviour for every module.
- **A called pass that fails after the imported pass succeeded is a failed scan** (typed error, `Pending`), never an imported
  listing that stands in for it.
- **The heap govulncheck loaded is returned to the operating system as soon as it finishes** (`debug.FreeOSMemory` after
  each pass), before the severity and threat-intel lookups that wait on the network. Nothing keeps the loaded packages or the
  call graph alive after the pass.

#### Machine-readable scan status and the dependency graph in the JSON

- **`scan_status`** (always present) says whether the result is final: `status` is `complete`, `pending` (the scan ran but a
  check the letter needs did not, so there is no letter), `interrupted` (the scan's deadline passed or it was cancelled) or
  `failed` (the vulnerability scan failed, even when the letter does not rest on it). `reason` is a stable code: the typed failure's reason (`missing_gosum`,
  `scan_deadline`, ...) for `failed` and `interrupted`, the pending check (`dependency_maintenance`, ...) for `pending`;
  `kind` says whether a retry can help (`transient`, `permanent`, `too_large`); `detail` is one sentence. Only `complete`
  is a whole result. In Go: `runner.Result.ScanStatus`, `scanner.ScanStatusOf`, `report.JSONOptions.ScanStatus` (when it is
  nil the writer works the status out from the grade alone).
- **`dependency_graph`** (always present): `root`, `source` and `edges`, `[{"from": "a", "to": "b"}, ...]`, which module
  requires which, by module path, sorted and without duplicates (`edges` is `[]`, never null). The selected version of
  each module is in `dependencies[]`. `source` is `go_mod_graph` for the full graph; for `go_mod_requires` (the go command
  could not run) and `direct_only` the edges are the main module's requirements only. In Go: `resolver.Graph.Edges()` and
  `resolver.Graph.Source`.

#### Analysis and grading are separate: `runner.Analyse` and `runner.Grade`

- **`runner.Analyse(ctx, opts) (*runner.Analysis, error)`** does what depends on the module's code and not on the day: the
  go.mod, the build list and requirement graph with the test-only / in-build / platform classification, the go.mod and
  go.sum audit (`go mod verify` included), the CI/CD audit, and govulncheck's findings with their tiers, call paths, and the
  severity and known-exploited status they had when it ran. It is JSON-serialisable (`schema_version`, `identity`,
  `analysed_at`, `go_mod`, `graph`, `vulnerabilities`, `vulnerability_scan`, ...) and meant to be stored.
  `Analysis.Complete()` says whether it can be kept as final (the scan ran and was not cut short) and `Analysis.Status()`
  gives its machine-readable state.
- **`Analysis.Identity`** is everything it depends on: module version or commit (`Options.SelfVersion`, the new
  `Options.Commit`), the SHA-256 of go.mod and go.sum, the Go release, the govulncheck and unisupply versions, the called-pass
  setting, and an **advisory fingerprint** of the build list (and the standard library) from the vulnerability database's
  module index. `Identity.Key()` is one hex string for all of it; an analysis whose key has not changed is still valid.
  If the index cannot be read the fingerprint is empty and the analysis is still made.
- **`runner.Grade(ctx, analysis, facts, date, opts) (*runner.Result, error)`** applies Grading v2 to an analysis with the facts
  and the date of the day: maintenance status (archived, deprecated, last release and activity), fix dates, severity and
  known-exploited status, the module's own advisories, and the grade. It never changes the analysis, so one stored analysis
  is graded every day, and it does not read the module's files. The result is the same `Result` that `Run` returns.
- **The CLI and `runner.Run` are `Analyse` followed by `Grade`**, and give the same output as before (checked on real
  modules, JSON and text, against the previous build). One difference in the progress output on stderr: the CI/CD audit
  stage now runs before the maintenance stages, not after them. `Run` does not ask for the advisory fingerprint, so the CLI
  makes no extra request.
- **`resolver.Graph`, `resolver.Dependency` and `parser.GoMod` have JSON tags** (snake_case) so an analysis can be stored.

#### A facts store behind an interface

- **`facts.Store`** (new package `pkg/facts`) is where unisupply reads what is known about a module or an advisory outside
  its code: module status (`facts.Module`: the maintenance record), advisories (`facts.Advisory`: severity, known-exploited
  status) and fix releases (`facts.Fix`: release date, the Go the fix needs), each with a `FetchedAt`. `facts.Memory` is the
  in-process implementation, `facts.None` the empty one; gorisk will plug in a Postgres-backed one. `facts.Policy` says how old
  a fact may be (`DefaultPolicy`: status and advisories a day, fix dates thirty days), measured to the grade's date.
- **`Grade` reads through it**: a fresh module status is used instead of a lookup (and the maintainer analysis, which the
  grade does not use, is made only for modules that were not in the store), a fix release in the store saves the proxy
  requests, and a severity or known-exploited status in the store that is newer than the analysis replaces the analysis's.
  What a lookup finds is written back (only whole answers: a status whose archived flag could not be read is not stored).
  With a nil store `Grade` and `Run` look everything up as before; the CLI passes none, and keeps the per-request disk caches the
  scanners already have.
- **Not done:** reading the archived flag from deps.dev / OpenSSF Scorecard before GitHub. deps.dev has no archived flag, and
  Scorecard's snapshot (two months old when checked) can only say "archived" in free text; the reasons are written as a TODO
  in `pkg/facts`. Severities already come from OSV first, and activity from the module proxy first.

#### Which modules' advisories changed: `pkg/vulndb`

- **`vulndb.Client.ChangedModules(ctx, since)`** reads the Go vulnerability database's index
  (`https://vuln.go.dev/index/modules.json.gz`, a gzip JSON array of `{"path", "vulns": [{"id", "modified", "fixed"}]}`, and
  `index/db.json`, `{"modified"}`) and returns the modules that have an advisory modified after `since`, with the advisory IDs.
  It reads `db.json` first and stops there when the database has not changed since. `Index.ChangedSince`,
  `Index.ChangesSince` and `Index.Fingerprint(modules)` work on a fetched index; a fingerprint also sees an advisory that was
  removed, which no timestamp can.

#### One scan, two outputs, and an exit code for a failed scan

- **`--sbom-out <file>`** writes the CycloneDX SBOM of the same scan next to whatever `--format` wrote, so one run gives the JSON
  report and the SBOM (`unisupply -f json -o report.json --sbom-out sbom.json`). It is refused before the scan when it names the
  same file as `--output`.
- **`--analysis-out <file>`** also writes the stored `runner.Analysis` (JSON, with the advisory fingerprint in `identity`) of the same
  scan, for `runner.Grade` to grade again later without the module's files. It is refused before the scan when it names the
  same file as `-o` or `--sbom-out`; nothing is written when the scan failed before an analysis existed. The other outputs
  and exit codes are unchanged. In Go: `runner.RunAnalysed`.
- **Exit code 4**: the scan failed or was interrupted (`scan_status.status` is `failed` or `interrupted`) and the report was still
  written. Before, such a scan exited 0 with a Pending grade. A policy violation (2) takes precedence; Pending (a check the letter
  needs did not run) and offline mode are `pending`, not failures, and still exit 0. A zero-dependency module with no
  `--module-version` has no report; when its vulnerability scan failed, `--format json` writes the `scan_status` alone, as for
  a scan that could not start, and the exit code is 4. The error line says the reason code once
  (`scan failed: needs_newer_go: go.mod requires go >= 1.99`).
- **A scan that could not start writes JSON too**, with `--format json`: the whole document is `{"tool", "version",
  "generated_at", "scan_status": {"status": "failed", "reason": "no_go_mod", "kind": "permanent", ...}, "error": ...}`, next to
  the unchanged error line and exit code 1. Other formats write nothing, as before. The JSON is published, so the path of the project
  on the scanning machine is cut out of `scan_status.detail` and `error` (`no go.mod found in .`); the error line keeps the path given.
- **`scan.go_version`** (the Go release the standard library was matched against) is always present once a scan started: when
  govulncheck's output does not say, the release unisupply gave it as `GOVERSION` is used.

#### Read shared facts from gorisk's facts API

- **`facts.HTTPStore`** (`facts.NewHTTPStore(base, key)`) is a read-only `facts.Store` over gorisk's shared-facts API
  (`GET {base}/api/v1/facts/modules?path=&version=`, `/advisories/<id>`, `/fixes?module=&version=`), so a scan outside gorisk reads
  what gorisk knows instead of looking it up. The key goes only in `Authorization: Bearer`, never in a URL, an error or a log.
  A 404 is a miss; any other failure (401/403, 5xx, network, bad JSON) is a miss with the error returned, which unisupply ignores,
  so the service being down never fails a scan; after a 401/403, or two requests in a row that get no answer (a network error,
  a timeout, a 5xx), no further request is made in that run, so a service that hangs costs the timeout twice, not once per
  lookup. The requests and answers are in `docs/facts-api.md`. `Retry-After` is honoured once
  (up to 5 s, otherwise a miss). Requests time out after 10 s, send `User-Agent: unisupply/<version>`, never follow redirects,
  and are cached in memory so a scan asks for a fact once. HTTPS is required unless the host is loopback. `Put*` do nothing:
  a scan never writes to the shared facts, which keeps private module names out of them.
- **CLI:** `--facts-url` (env `UNISUPPLY_FACTS_URL`) and the key from `UNISUPPLY_FACTS_KEY` or `--facts-key-file`. `--facts-key`
  is refused (a flag value shows in the process list). Not combinable with `--offline`. `runner.Options.Facts` is the store
  `Run`/`RunAnalysed` grade with; the scanners' disk caches stay underneath.

#### Private modules are never looked up

- **A module matched by `GOPRIVATE` / `GONOPROXY` (or by `runner.Options.PrivatePatterns` / `--private-modules`, a comma list that
  replaces them) is in no outbound request and no facts-store call.** Before, the maintenance, maintainer, activity, resilience,
  fix-date, response-history and Trust Index lookups sent private import paths to proxy.golang.org, GitHub and the Trust Index. The
  matching is Go's (`module.MatchPrefixPatterns`; `scanner.NewPrivateModules`). The module itself, when private, is skipped too.
- **Private modules are not graded on upkeep**: their row is `not_assessed` with `private: true` (also `dependencies[].private` in
  the JSON), they never make the grade Pending for "upkeep unread", and a note says they were not looked up. See "Private modules"
  in `docs/grading.md`.
- **`--private-modules` also reaches the go command.** The CLI adds the list to `GOPRIVATE` (and to `GONOPROXY` and `GONOSUMDB` when the
  environment sets them) before the scan, so `go mod graph`, `go list`, `go mod verify` and govulncheck's loader do not send a
  private path to the module proxy either. A library caller puts the same list in `GOPRIVATE`.

### Improvements

#### Behaviour changes for existing callers

- **`--called-pass auto` is the default.** govulncheck's call-graph pass runs only when it can change the letter; findings
  that skip it are reported as imported, with no call path, and a module whose packages do not compile can be graded from
  its imports. `--called-pass always` (`scanner.CalledPassAlways`) keeps the previous behaviour. See "Imported pass first,
  called pass only when it can change the letter".
- **Exit code 4** when the scan failed or was interrupted and the report was still written. Before, such a scan exited 0
  with a Pending grade. A policy violation (2) takes precedence; Pending and `--offline` still exit 0. With
  `--format json`, a scan that could not start now writes a JSON document with `scan_status`, next to the unchanged error
  line and exit code 1.
- **`scan.go_version` is always present** once a scan started: when govulncheck's output does not say, the Go release
  unisupply gave it is used.
- **Private modules (`GOPRIVATE` / `GONOPROXY`, or `--private-modules`) are not looked up**: no proxy, GitHub, Trust Index
  or facts-store request names them, and their rows are `not_assessed` with `private: true` instead of making the grade
  Pending for unread upkeep.

#### A stored analysis is graded again with today's facts, and says when it needs a new scan

- **`runner.Grade` is `Pending` on `called_pass` when the analysis skipped the called pass (`--called-pass auto`) and the facts of the
  day (a known-exploited entry, a higher severity) mean the called pass could now change the letter.** Before, an imported finding
  kept a letter that a called one would not get, with `scan_status: complete`. The advisory fingerprint does not see such a change,
  so the grade asks again. See "A later grade" in `docs/grading.md`.
- **A grade made from `--called-pass never` has a note** that says its letter is a floor.
- **`dependency_graph.edges` holds only module paths**: the go.sum fallback's `(from go.sum)` placeholder is not an edge.
- **`--analysis-out`, `--sbom-out` and `-o` are compared as paths**, so `./r.json` and `r.json`, or a symbolic link, are the same file.

#### Dependencies

- Upgraded `github.com/unidoc/unipdf/v5` `v5.1.0` → `v5.2.0` (direct). It raises `github.com/stretchr/testify` to
  `v1.12.1` and `github.com/unidoc/pkcs7` to `v0.4.1`, and adds `go.yaml.in/yaml/v3` `v3.0.5`. unipdf imports testify
  from non-test code, so `go.yaml.in/yaml/v3` ships in the binary; its NOTICE text is now in `NOTICE`.

### Security Patches

- **Built with Go 1.26.10 instead of 1.26.9**, clearing GO-2026-6809 (`crypto/x509` does not distrust compromised
  intermediate certificates), the known issue of the v0.8.0 binaries. govulncheck reported it as reachable from unisupply.
  Building from source now needs Go 1.26.10 or newer, and so does a module that requires unisupply v0.9.0 (`go get`, or a
  library caller of `pkg/runner`), since `go.mod` says `go 1.26.10`. CI tests against Go 1.26.10 and 1.27.3 (1.27.3 is
  the first 1.27 release with the fix).
- Upgraded `golang.org/x/net` `v0.61.0` → `v0.62.0` (GO-2026-6860, GO-2026-6866: quadratic text-node coalescing and
  raw-text namespace checks in `x/net/html`). unisupply imports the package but govulncheck finds no call to the affected
  code; it is pulled in through UniPDF. No other module moves.

## [0.8.0] - 2026-10-23

Library-caller release. A failed scan now comes back as a typed
`*scanner.ScanError` with a `Kind` (transient, permanent, too large) and a
stable reason code, so a service that embeds `runner.Run` can decide whether to
retry; the JSON carries the same `code` and `kind` under `grade.pending`. A
panic in a scanner worker is returned as an error instead of ending the
process, and `Options.Timeout` is documented and tested as a per-request limit.
`scanner.ScanVulns` now returns an error when govulncheck fails (see
Improvements). The grading rules are unchanged from v0.7.0.

Known issue: the v0.8.0 release binaries are built with Go 1.26.9, which has
GO-2026-6809 (`crypto/x509` does not distrust compromised intermediate
certificates; fixed in Go 1.26.10). govulncheck reports it as reachable from
unisupply. To get the fix, install with Go 1.26.10 or newer
(`go install github.com/unidoc/unisupply/cmd/unisupply@v0.8.0`).

### New Features

#### Typed scan failures with stable reason codes

- **A failed scan now comes back as a `*scanner.ScanError`** (use `errors.As`) with a `Kind` that says whether a retry
  can help (`FailTransient`: network, timeout, rate limit; `FailPermanent`: the project cannot be scanned as it is;
  `FailTooLarge`: a limit was exceeded), a stable `Reason` code, and `Err`, the tail of govulncheck's or the go
  command's own output (the last 40 lines or 4 KiB). `Error()` is `reason: cause`, `Summary()` is the same on one line,
  and `Kind.String()` gives `transient`, `permanent` or `too_large`. The zero `Kind` is `FailPermanent`, so a
  `ScanError` built without one is never retried.
- **The reason codes are exported constants** and are a contract: `needs_newer_go`, `no_go_mod`, `multiple_mains`
  (`func main` declared twice), `mixed_packages` (two package names in one directory), `no_packages`, `cgo_only`,
  `build_constraints` (an imported package, a dependency or one of the project's own, has no Go file for this build: cgo
  off, another GOOS, a build tag), `cgo_dependency`, `missing_gosum`, `module_fetch`, `rate_limited`,
  `vulndb_unreachable`, `scan_deadline`, `internal_panic` and `unknown`.
  An unknown failure is `FailPermanent`. `cgo_only` is reported when cgo is off for the scan and a file of the module
  imports `"C"`; without that, "no packages matched" is `no_packages`. `cgo_dependency` is reported when cgo is off for
  the scan and the excluded package's own files import `"C"`; without that, the failure is `build_constraints`.
- **A scan stopped by its context's deadline is `scan_deadline`** (`FailTooLarge`), and `errors.Is(err,
  context.DeadlineExceeded)` holds for it. A permanent cause in the output still wins over the deadline, and a scan whose
  context was canceled is `unknown`. Once the context has ended, network text in the output is not read as
  `module_fetch` or `rate_limited`: the timeout is the scan's own.
- **`module_fetch` covers the network faults of a download**: a refused or timed-out connection (`dial tcp`, `i/o
  timeout`, `connection timed out`), a cut download (`unexpected EOF`), an HTTP/2 stream reset (`stream error: stream
  ID 3; INTERNAL_ERROR`) and a 5xx from the proxy. Network wording that no rule knows is `unknown`, which is
  `FailPermanent`: a caller that retries should give `unknown` a small, bounded number of retries rather than none.
- **`rate_limited` matches the wording of a refused request** (`rate limit exceeded`, `secondary rate limit`, `429 Too
  Many Requests`), not a package path such as `go.uber.org/ratelimit` in a build error.
- **Where it appears:** `Result.VulnScanErr` (still typed `error`) when the vulnerability scan fails, the error of
  `scanner.ScanVulnsWithOptions`, and the early failures of `runner.Run` (no go.mod, an unreadable go.mod, dependency
  resolution). `scanner.CheckToolchain` is unchanged, and the CLI's error line prints only the cause, as before. Report
  warnings change in two ways: a refused toolchain's line now carries the code
  (`Vulnerability scan failed: needs_newer_go: this unisupply was built with ...`), and a package-loading failure names
  the project's files relative to the project (`b.go:3:6: ...`), not by their path on the scanning machine.
- **`grade.pending` in the JSON has `code` and `kind`** when the vulnerability scan failed with a typed scan failure:
  the reason code (`"code": "multiple_mains"`) and the kind (`"kind": "permanent"`, or `transient`, `too_large`). They are
  set only for the `vulnerability_scan` check and are absent for any other, and for a scan that failed with an error that
  is not a `ScanError`. A caller that decides on a retry reads `kind`; `reason` keeps its text, with the code in front, and
  is for people.

### Improvements

#### The published reason for a failed scan names the cause

- `grade.pending.reason` and the text and PDF reports used to end at `govulncheck: loading packages:` when the packages
  could not be loaded, because only the first line of the error was kept and the cause is on the following lines. They
  now give the reason code and the line that decided it, for example
  `multiple_mains: b.go:3:6: main redeclared in this block`, even when an unrelated error is listed before it. The line
  starts at the cause, without govulncheck's `loading packages: err: exit status 1: stderr:` wrapper
  (`needs_newer_go: go.mod requires go >= 1.27.0 (running go 1.26.9; GOTOOLCHAIN=local)`), and is held to 4 KiB. The
  project's directory and the module cache are cut from the text (as the go command reports them, symlinks resolved), so
  the reason does not carry a path of the scanning machine: a dependency reads `github.com/x/y@v1.2.3/...`. GOROOT paths
  are kept.

#### Behaviour change: `ScanVulns` returns an error when govulncheck fails

- `scanner.ScanVulns` and `scanner.ScanVulnsWithOptions` used to return a nil error when govulncheck failed: the failure
  was only in `warnings`, with `scanned` false and any partial vulnerabilities it had parsed. They now return a
  `*scanner.ScanError` as well, next to the same `vulns`, `warnings` and `scanned`. A caller that stops at
  `if err != nil { return }` now drops the partial results and warnings it used to get: keep reading them, or branch
  with `errors.As`. `runner.Run` handles this. The early errors of `runner.Run` were errors before; their `Error()` now
  starts with the reason code (`no_go_mod: no go.mod found in ...`).

#### `Options.Timeout` is a per-request limit

- `runner.Options.Timeout` bounds each outbound HTTP request of the scanners, never the scan. Give the scan its limit
  as the deadline of the context passed to `Run`; passing it as `Timeout` lets one stalled request use all of it. The
  documentation now says so, and tests pin it: the timeout fires without a context deadline, and a shorter context
  deadline wins. govulncheck's fetch of the vulnerability database and the go command's module downloads are bounded
  only by the context.

#### Dependencies

- Upgraded `golang.org/x/vuln` `v1.8.0` → `v1.9.0` (direct dependency). govulncheck runs in-process, so
  `scan.govulncheck_version` now reads `v1.9.0`.
- Upgraded `golang.org/x/mod` `v0.41.0` → `v0.42.0` and `golang.org/x/term` `v0.46.0` → `v0.47.0` (direct), and
  `x/crypto`, `x/net`, `x/sync`, `x/sys`, `x/telemetry`, `x/text`, `x/tools` to current releases. None of these
  upgrades clears an advisory: govulncheck reports the same findings for v0.7.0 and v0.8.0.

### Bug Fixes

- **A panic in one of the scanners no longer ends the calling process.** A panic in a worker goroutine of the dependency
  resolver or of the maintenance, maintainer, activity, resilience, fix-date and response-history scans was not
  recoverable by the caller, and ended a service that embeds `runner.Run`. The worker's panic is now carried back to
  `Run`, which returns a nil `Result` and a `*scanner.ScanError` with reason `internal_panic` (permanent) whose `Err`
  is the panic value and the stack of the goroutine it happened in. Panics inside govulncheck's own goroutines, fatal
  runtime errors such as concurrent map writes, and the process being killed are not covered.

## [0.7.0] - 2026-10-16

Grading release. The published result is now one letter, A to F, with the row
that decides it and the evidence behind it, in place of the 0-100 risk score.
This is a breaking change to the JSON, text, PDF and SBOM output and to the
policy file (see "Breaking: Grading v2" under Improvements). The scan pipeline
is now an importable package, `pkg/runner`. The grade's inputs are more
precise: how each reachable vulnerability is reached, severity from OSV alias
records, which modules are in the build, maintenance from the default branch's
last commit, go.mod deprecation notices, and standard-library vulnerabilities.

### New Features

#### Inputs of the grade

- **The module's own advisories** (`scanner.ScanModuleAdvisories`): OSV advisories for the exact published version of
  the scanned module, assumed called (govulncheck does not check the module it starts from).
- **Fix-release dates** (`scanner.ResolveFixDates`, `ResolveStdlibFixDates`): the later of the advisory's fix date and the
  module proxy's time for the first fixed version.
- **Retraction** is read from the `retract` directives in the latest go.mod and graded like deprecation.
- **Archived status** now follows the repository a module is published from (vanity paths such as `gopkg.in/yaml.v3`),
  and an archived flag that could not be read is reported as unchecked, never as not archived. A repository that does
  not exist (404) is reported as `repo_not_found` and is not blamed on the GitHub API.
- **Build status:** a module that is not listed in `go.mod` and is reachable only from a build-tag-only requirement is
  now classified as not built instead of unknown (Go 1.17 and newer `go.mod` files).
- **Strongest call path:** a path that does not just format a message (`fmt`, `log`, an `Error` or `String` method) is
  preferred, and `condition` says what the project must do to reach the vulnerable code.
- **Response history** (`scanner.ScanResponseHistory`, `--response-history`): the median number of days the project took
  to adopt comparable fixes, with at least three samples.
- **Request bounds:** the resilience scan samples at most 24 versions per module and a shared budget of 3,000 date
  requests, and GitHub repository, owner and latest-commit answers are cached per scan.



- **Audit fixes after review (same release):**
  - `--module-version` must be a full version (`v1.4.0`, `v1.4.0-rc.1`, `v2.0.0+incompatible`), checked before any scan;
    `--response-history` needs `--module-version`. A policy is now evaluated even for a module with no dependencies (it
    used to be skipped with the report), and `--help` says the exit code ignores the grade unless a policy is given.
  - The grade notes what it could not check instead of reading it as clean: a reached finding whose known-exploited status
    could not be checked (CISA catalog), and modules whose archived flag was never read for a reason other than a failed
    call. A row whose upkeep could not be read has no letter. A checksum mismatch is always reported
    (`checksum_mismatch`), also when another row already scores F.
  - A module confirmed not to be compiled in is graph-only whatever its reachability says; `C*` marks only a C that
    rests on an estimate; a row's vulnerability score is capped at 100; the +5 further-advisory step is for reached findings
    only; Pending is decided on the letter a missing check could change, not on the score.
  - Request bounds: the fix-date stage shares one 60-second deadline, response history is bounded (fixes per dependency,
    a request budget and a deadline), and the resilience budget is allocated in module order so a scan is repeatable.
  - A Pending grade publishes no score and no deciding row (what is known is in `pending.known`); the same vulnerability under
    two identifiers merges the same way whatever the order; the archived flag of `gopkg.in/*` modules is read through the
    host's repository convention (the module proxy records no origin for most of them); `-f` and `--policy-preset` are
    checked before the scan; the token is validated when `--module-version` is set even for a module with no dependencies;
    `policy.Evaluate` no longer panics when only a grade is passed.
  - The retired score wording is gone from the published warnings; `.github` workflows and scripts read the grade.

#### How long the fix existed before the scanned version was released

- With `--module-version`, the module proxy's release time of that version (`scanner.ModuleVersionTime`, cached) is
  compared with each fix's release date. The JSON `response.fix_age_at_release_days` and the text "Fix available for 87
  days before this version was released (120 days to the scan date)" say how long the fix had existed at release; both are
  absent when the release time is unknown or the fix came after the release. The letter does not change.

#### NVD API key for severity lookups

- **`--nvd-api-key` (or `NVD_API_KEY`) raises the NVD rate limit** of the CVE
  severity fallback from 5 to 50 requests per 30 seconds. The key is sent only
  as an `apiKey` header to `services.nvd.nist.gov`, with surrounding whitespace
  trimmed. A key NVD rejects (404 with `message: Invalid apiKey.`, or 401)
  produces one warning and the scan continues unauthenticated, so a bad key
  never costs severities that no key would have found. A 403 does not drop
  the key. `pkg/runner.Options`
  gains `NVDAPIKey`, and `scanner.ScanVulnsWithOptions` is the new entry point
  (`ScanVulns` is unchanged).

#### Call path for every reachable vulnerability

- **JSON reports now carry `call_path` on each vulnerability whose
  reachability is `called`:** one example of how the project reaches the
  vulnerable function, outermost frame first, condensed to the entry frame, the
  frame where each package hands over, and the vulnerable function itself
  (at most 8 entries). A longer path is cut in the middle and a `"..."` entry
  marks the cut, so a consumer must not treat every entry as a function name.
  When a vulnerability has several vulnerable symbols the shortest path is
  kept, with ties broken on the path string, so the choice does not depend on
  govulncheck's output order. It is static-analysis evidence of reachability,
  not proof of exploitability. Vulnerabilities that are only `imported` or
  `required` have no call path. `pkg/runner.Result` carries the same field
  through `scanner.Vulnerability.CallPath`.
- **`call_trace` gives each `call_path` entry a source position (#134).** It is
  an array of `{name, module, version, file, line, column, project, elided}`
  objects (empty fields omitted), the same length and order as `call_path`,
  present only for `called` findings; the cut slot is `{"elided": true}`. A
  non-sink frame's position is the call it makes and the last entry's is the
  vulnerable function's declaration; because the path is condensed, a kept
  frame's position can point at a call to a dropped frame. `file` is relative
  to that frame's own module (the standard library's to GOROOT), so read it
  with `module` and `version`; it is dropped when govulncheck reports an
  absolute path or one outside the module, while `line` and `column` are kept.
  `project` is true for frames in govulncheck's scan roots, taken from its
  `SBOM` message, and is false everywhere with a govulncheck that emits none.
  Equally short paths are ordered on the path string and then on frame
  positions. Exposed as `scanner.Vulnerability.CallTrace` and
  `scanner.CallFrame`.
- **`called_symbols` lists every vulnerable symbol found called for an
  advisory in a module (#134).** govulncheck emits one finding per symbol while
  `call_path` keeps one path. The list is sorted, deduplicated and capped at 20
  (the first 20 in sorted order). Exposed as
  `scanner.Vulnerability.CalledSymbols`.
- **Text and PDF reports show a `Reached via:` line under each called
  finding.** For example `Reached via: example.com/u1repro.main (main.go:13) →
  golang.org/x/crypto/ssh/agent.keyring.Add`. `(file:line)` is shown only on
  project frames, `...` marks a cut, and a `Vulnerable symbols called:` line
  follows when there is more than one symbol. The PDF separates frames with
  ` > ` because its standard font has no arrow glyph. There is no call-site
  count: govulncheck emits one representative stack per symbol, so the number
  of call sites is not in its output. `call_trace` and `called_symbols` do not
  affect scores or policy results.

#### `pkg/runner`: the scan pipeline as an importable package

- **`runner.Run(ctx, Options)` runs the full scan-and-score pipeline in
  process.** `cmd/unisupply` now calls it, so the CLI and library callers share
  one implementation; flags and output are unchanged. Offline mode is the
  process-wide `pkg/offline` switch, so call `offline.Enable()` before `Run`.
- **`Result` tells a library caller when a scan is incomplete.**
  `VulnScanErr` is non-nil when the vulnerability scan did not complete, and
  `Interrupted` is true when the context ended before every scanner finished.
  A caller must not present either as "no vulnerabilities".
- **`Options.RequireGithubToken` and `Result.GithubTokenRejected`.** `Run`
  validates `Options.GithubToken` with GitHub before the scanners use it. With
  `RequireGithubToken`, a missing, rejected or unvalidated token fails `Run`
  with an error wrapping `runner.ErrGithubTokenPrecondition`; without it, a
  rejected token is dropped, the scan runs unauthenticated, and
  `GithubTokenRejected` is set.

### Improvements

#### Breaking: Grading v2, one letter A to F instead of a 0-100 score

The published result is now a letter with the evidence behind it, decided by one rule you can trace (see
[docs/grading.md](docs/grading.md)). **This changes the JSON, text, PDF and SBOM output and the policy file, and it
breaks consumers that read the old fields.**

- **New `grade` object in the JSON report, and in `pkg/runner.Result.Grade`.** The module itself and every dependency
  get one score (the higher of its vulnerability score and its upkeep score); the letter comes from the worst row, which
  the result names with a one-sentence reason. Called vulnerabilities score 90/70/45/15 (critical/high/medium/low),
  imported-only code at most 50, graph-only findings are shown and not graded, a called known-exploited finding is F,
  test-only findings are halved, archived or deprecated modules count up to C only, and whole-tree rules raise the letter
  (three called high or critical findings, any called critical, a checksum mismatch: F; five called or imported high or
  critical findings: at least D). A finding with no published severity is scored as medium and the letter is marked `C*`.
- **Pending.** When a check the grade needs did not run (vulnerability scan failed, scan did not finish, the module's
  own status or advisories could not be read, a dependency's maintenance data is missing and could change the letter) the
  grade has no letter and says which check and why. It is never an A.
- **Response window.** A fix released within the last 14 days is labelled with the date its window ends; the label never
  changes the letter. `fix_released_at` and `fix_date_source` come from the module proxy.
- **Deprecated, kept for one release (JSON only), derived from the grade:** `overall_risk_score` (the worst row's policy
  value), `overall_risk_level` (the coarse band of the letter: A and B read LOW, C MEDIUM, D HIGH, F CRITICAL, UNKNOWN
  without a letter), `headline` (the deciding row in the old shape, with an empty `candidates`), the `*_risk_count`
  summary fields (dependency rows by level) and the per-dependency `risk_score` / `risk_level`. They no longer carry their
  old meaning (a weighted risk score); `deprecated_fields` in the report lists them. On a Pending result
  `overall_risk_score`, `headline.score` and the per-dependency `risk_score` are omitted (not 0, which a v1 gate would
  read as the cleanest result); `overall_risk_level` stays `UNKNOWN`. Read `grade` instead: they are removed in the next
  release.
- **Removed from every output (no equivalent in the grade):** `headline_driver`, `mean_dep_risk_score`,
  `severity_adjusted_vuln_score`, `worst_cve_*`, `diagnostics`, `debug_scoring`, `headline_unscored_reason`, the
  per-dependency `score_breakdown` and `risk_factors`, `severity_scored`, `takeover_candidates` (and
  `pkg/runner.Result.Takeovers`), the AI-generation and EPSS-adjusted displays, and the SBOM `unisupply:risk_score` /
  `unisupply:risk_level` (now `unisupply:grade` and `unisupply:grade_reason`). The Go types behind them in `pkg/report`
  (`JSONTakeover`, `JSONScoreBreakdown`, `JSONDiagnostics`, `JSONCandidate`) are removed; `JSONHeadline` and the
  deprecated fields above remain.
- **CLI:** `--min-risk` and `--debug-scoring` are removed. New `--module-version` grades the scanned module itself at a
  published version, and `--response-history` adds how fast the project adopted past fixes.
- **Policy:** `max_risk_score` and `max_overall_score` are removed (a policy file that contains them is rejected). New
  `max_grade` ("A" to "F") and `allow_pending`. A Pending grade fails `max_grade` unless `allow_pending` is set. The
  presets are `strict` = B and `moderate` = C. `pkg/policy.EvalInput` gains `Grade`.
- **Standard library findings** are graded as a row named `stdlib`.
- **Go API breaks** (library callers of `pkg/report`, `pkg/policy`, `pkg/runner`, `pkg/grade`):
  - `report.TextOptions`, `report.JSONOptions` and `report.PDFOptions` no longer have a `Takeovers` field.
    `report.TextOptions.MinRisk` is removed too (no flag set it), and the text writer no longer prints the
    `debug_scoring` block.
  - `report.JSONReport` loses `OverallRisk`, `OverallLevel`, `MeanDepRiskScore`, `SeverityAdjustedVulnScore`,
    `HeadlineDriver`, the headline and diagnostics objects, `takeover_candidates` and the per-dependency risk fields.
    The types `report.Headline`, `JSONHeadline`, `JSONCandidate`, `JSONDiagnostics`, `JSONScoreBreakdown` and
    `JSONTakeover` are removed. `JSONDependency` loses `RiskScore`, `RiskLevel`, `RiskFactors` and `ScoreBreakdown`,
    `JSONSummary` loses the `*RiskCount` fields, and `JSONVuln` loses `SeverityScored`.
  - `report.SBOMOptions` gains `Grade`. CycloneDX and SPDX carry `unisupply:grade` per component with the same label as
    the text report (`C*` when estimated) and no property or annotation for a row with no letter, plus the overall grade
    (a letter, or `PENDING (<check>)`) on the root component (CycloneDX `metadata.component`) and as an SPDX document
    annotation.
  - `policy.Policy.MaxRiskScore` and `MaxOverallScore` are removed. `MaxGrade` and `AllowPending` are new. An enabled
    `max_grade` **fails** when `policy.EvalInput.Grade` is nil (grading did not run), and on a Pending grade unless
    `AllowPending` is set. `Result.FormatText` now prints warnings on a PASS (`PASS (1 warning): ...`) and counts only
    errors in the `FAIL: N policy violation(s)` line, listing warnings separately.
  - The AI-generation scanner no longer runs and its result is not published (`pkg/scanner/aigen.go` is kept but not
    called).
  - Fixes that need a newer Go: each finding with a fix now says which Go the fixed version needs (`fix_requires_go`, the `go`
    directive of its go.mod, read from the module proxy) and whether taking it raises the scanned module's minimum Go
    (`response.fix_compat` = `raises_minimum` | `compatible`, in the response text); `grade.notes` and `grade.fixes_need_newer_go`
    count them. The letter does not change for it. New `scanner.ResolveFixGoRequirements`, `Vulnerability.FixRequiresGo`.
  - Severity lookups (from the 214-module replay): a lookup that FAILED is now a check that did not run, not an
    unpublished severity. NVD requests are paced (5 per 30 s without `NVD_API_KEY`, 50 with), retried with backoff and
    `Retry-After` (up to 3 times, within a 3-minute budget), and every CVSS v3.1, v3.0 and v4.0 metric counts, also a
    Secondary (CNA) one with the record still "Awaiting Analysis". When it still fails, the grade is Pending
    (`pending.check` = `severity_lookup`) if a different severity would change the letter; before, the finding was
    estimated as MEDIUM and 23 modules hit by the 8 Oct x/net advisories graded `C*` instead of F. `grade.Finding` has the
    new field `SeverityLookupFailed`.
  - A dependency with no tagged release (the proxy answers 404 for `@latest`) is read at its pinned version, so it no
    longer leaves the grade Pending for ever (`itchyny/go-yaml`).
  - `runner.Options.StrictArchivedStatus` is new (`--strict-archived`, default off): by default a grade is given when the
    only gap is a dependency's archived flag that GitHub's rate limit kept unread (an archived dependency adds at most 20 to
    its row): the result lists the modules in `grade.archived_unread` and says in a note that the letter may be one band
    better. With the strict rule the grade is Pending instead (a service that publishes letters sets it). The module's
    own archived flag is always required.
  - `runner.Options.GradeStdlib` is new (`--grade-stdlib` on the CLI, default off): the Go standard library's advisories
    are always listed (`runner.Result.StdlibVulns`, with the Go release they were matched against in `grade.notes`), but
    they decide the letter only when it is set, as in the agreed rules. A module with no dependencies runs the
    vulnerability scan too and lists them (with the scan block); a failed scan is Pending only under `--grade-stdlib`,
    otherwise a warning. The "scanned at go1.x" note is written only when the scan ran (also on the multi-dependency
    path, where it said so after an offline or failed scan).
  - `archived_unread` and its note appear only when an unread archived flag could change the letter (an unread flag adds
    at most 20 to a row, so only an A can move); on C, D and F, or when the row already scores 20 or more, the list is
    empty and there is no note. A policy `max_grade` now fails when the letter equals the maximum and
    `archived_unread` is not empty (`max_grade: "A"`), and otherwise passes with a warning naming how many flags were
    unread and saying to set `GITHUB_TOKEN`.
  - The CISA KEV catalog fallback has an age cap of 30 days (`scanner.KEVMaxStaleAge`): a cached copy older than that is
    not a catalog, so known-exploited status is unchecked (Pending `known_exploited`, as with no catalog); within it,
    the note and warning state the copy's date and age.
  - `scan.govulncheck_version` is the version of `golang.org/x/vuln` linked into the binary (from the build info), not
    govulncheck's `scanner_version`, which in-process is unisupply's own version. It is omitted when the build info does
    not list it.
  - A locally replaced dependency is detected with go.mod's own rule (`GoMod.ReplacementFor`): a replace scoped to one
    version (`example.com/lib v1.0.0 => ../lib`) does not make another selected version local.
  - `grade.Result` gains `ChecksumMismatch` and `ChecksumDetail` (`checksum_mismatch`, `checksum_detail` in JSON), and
    a `grade.RowResult` may have an empty `Letter` (the key is present and `""`, not omitted): its upkeep could not be
    read (the text and PDF reports show `-`).
  - JSON contract since the first draft of this change: `upkeep_state` has the new value `not_assessed` (the module
    itself without a published version, a locally replaced dependency, the standard library); `pending.check` has the new
    values `checksum` and `known_exploited`; a Pending result has neither a letter, a `deciding` row nor a `score`.
- **Published scan warnings** no longer carry the retired score language: lines about excluded axis weights, scores
  that are "NOT comparable" and the high-EPSS "verify reachability manually" notice are dropped or shortened (for
  example "vulnerability scan did not run"). Warnings about data that could not be fetched are kept.
- **The 0-100 numbers kept in the grade rows** (`score`, `vulnerability_score`, `upkeep_score`, `grade.score`) are
  policy values shown for traceability, not a measurement and not a risk score. The CI/CD audit keeps its own 0-100
  score.
- **The repository's own CI** now reads `.grade.letter`, `.grade.pending`, `.grade.deciding` and `.grade.rows[]`; the
  weekly issue is filed on C, D, F or Pending. `.github/security-policy.json` sets `allow_pending`.

#### Scores can change in this release

- **Scores and policy results can change for existing projects, in both
  directions.** Scores can drop for repositories whose p95 or archived floor was
  set by a module that is only in the module graph and never built. Test-only
  classification now works for the first time, so every test-only discount (CVE
  tier, archived and CVE floors, time bombs, pseudo-version checks and the
  `forbid_pseudo_versions` exemption) applies to real scans; scores and policy
  results can change for repositories with test-only dependencies. Example from
  a real scan: `spf13/cobra` at `adbc881` went from 34 (driven by
  `gopkg.in/check.v1`, which is never built) to 26 (#135).

#### Build membership: `in_build` and `platforms`

- **JSON dependencies now carry `in_build` and `platforms`.** `in_build: false`
  marks a module that is in the module graph only: no package of it is imported
  by your code or your tests. `platforms` lists the operating systems
  (`linux`, `darwin`, `windows`) of a module built on only some of them, such as
  `github.com/inconshreveable/mousetrap` in `spf13/cobra`, which is imported
  only on Windows. Both are omitted when unknown, and an unknown value never
  discounts anything. The text and PDF reports label confirmed graph-only
  modules `outside build`, next to `test-only`.
- **Classification uses the main module's own package lists** (`go list -e
  -deps ./...` and `-deps -test ./...`, for each of linux, darwin and windows
  on amd64 and arm64, with `CGO_ENABLED` 0 and 1) instead of `go list all`.
  Every target is listed whatever the host, so the result does not depend on
  the machine the scan runs on. A package behind a custom build tag is not
  seen, so a module that `go.mod` requires directly but that no list contains
  is left unclassified rather than called graph-only, and so is every module
  reachable from it in the module graph (gin's `sonic` dependencies under
  `-tags=sonic`, for example). If one platform fails to list, the others still
  classify, and the warning names the one that failed. A module needed only by
  a go 1.24 `tool` directive is classified as outside the build. Under `--offline` these lists run with `-mod=readonly`,
  so the scanned project's `go.mod` and `go.sum` are never rewritten; when they
  need updating, classification is unavailable and the warning names that cause.
  See [docs/scanners.md](docs/scanners.md#build-membership).

#### The headline counts only modules in the build

- **`p95_dep_risk` and `archived_floor` ignore modules that are confirmed
  test-only or outside the build.** A module with an unknown classification is
  still counted. Previously an unmaintained module that was only in the graph
  could set the headline, or a HIGH archived floor, for code that is never
  compiled in.
- **The p95 driver is now deterministic and says when it is one of several.**
  Modules at the same score are ordered by module path, so repeated scans name
  the same module. When others share the score, the headline candidate carries
  `tied_with` (the number of other modules at that score) and its reason reads
  "one of N modules at S".
- **The headline says when dependency health alone decided it.** When the
  vulnerability scan ran and no vulnerability or integrity candidate scored,
  the reason now reads "no reachable vulnerabilities; grade reflects dependency
  health (maintenance, maturity) of built modules" before the driving module,
  so it is not mistaken for a vulnerability finding. Score and level are
  unchanged.

#### Modules outside the build are exempt from time bombs, pseudo-version checks and policy

- **Time bombs skip modules that are outside the build.** An archived or
  CRITICAL-CVE module that no package imports cannot detonate in the shipped
  code, so it is no longer listed.
- **A pseudo-version pin on a module outside the build is INFO with no score
  penalty**, as for a test-only module, and the `forbid_pseudo_versions` policy
  rule no longer fails on it.
- **The `no_unmaintained_months`, `no_archived` and `no_deprecated` policy rules
  skip modules that are outside the build.** `--policy-preset strict` no longer
  fails on an archived or unmaintained module that is only in the module graph,
  which the scorer already did not count. A module with an unknown classification
  is still checked, and so is a test-only module.
- **Some checks deliberately still apply to such modules:** CVE severity and
  `cve_floor` (reachability already discounts a vulnerability in a module that
  is not linked in), and `integrity_floor` and `forbid_replace_redirect` (a
  `replace` directive is a `go.mod`-level signal).

#### Maintenance uses the default branch's last commit

- **Scores can change in both directions.** A repository whose default branch
  is worked on but that rarely tags a release is no longer scored as abandoned,
  and a deprecated module is no longer scored by its dates at all (see below).
- **The maintenance score, the `unmaintained` risk factor, the unmaintained
  counts and the `no_unmaintained_months` policy rule use the newer of the last
  release and the last commit on the default branch.** The commit time comes
  from the module proxy (`@v/<branch>.info`, with the GitHub default branch,
  else `main`, then `master`), so it needs no token or GitHub quota and covers
  modules outside GitHub. With a token, the GitHub commits API is the fallback
  when the proxy query fails. GitHub's `pushed_at` is not used: it moves on
  pushes to any branch, Dependabot's included. The JSON `maintenance` object
  gains `last_activity`, `months_since_activity`, `activity_source` and
  `activity_branch`, and the text and PDF reports show "Last commit". The text
  report's maintainer section now labels its `pushed_at` date "Last push (any
  branch)". Without activity data the release age alone is used, as before.
  Branch queries time out after 10 seconds, and resolved branches and the
  `go.mod` files read for deprecation are cached on disk for 24 hours.
- **`no_unmaintained_months` is more lenient for repositories with recent
  default-branch commits:** a dependency passes when it was released or
  committed to within the limit, and the violation names both ages.

#### go.mod deprecation notices are read (#138)

- **A module is now deprecated when the `go.mod` of its latest version carries
  a `// Deprecated:` notice,** the way `go list -m -u` and `go get` report it.
  Before, only a 410 from the proxy counted, which almost never happens, so
  modules such as `github.com/golang/protobuf` were not reported. The message,
  which usually names the successor, is reported as
  `maintenance.deprecation_message`, in the text and PDF reports and in the
  `no_deprecated` violation.
- **A deprecated module's maintenance component is 100, like an archived
  one,** whatever its release or commit dates. `no_deprecated` is not enabled
  by either preset, so a custom policy that enables it can now fail on modules
  it previously passed.

#### Severity resolved from OSV alias records

- **Advisories whose severity was left `UNKNOWN` by NVD or GitHub rate
  limiting now resolve from OSV itself.** The GHSA and CVE aliases of an
  advisory are looked up on OSV before NVD and GitHub, which become fallbacks.
  CVSS v3.0/v3.1 vectors on CVE records are scored locally. The advisory's
  `severity_alias` JSON field names the alias that supplied the severity.
  On a cold, unauthenticated scan of a module with 35 reported advisories,
  NVD requests fell from 84 (68 rate-limited) to 24 (11 rate-limited), and the
  advisories with a published severity that were left `UNKNOWN` now resolve.
- **`severity_source: "unscored"` separates "not published yet" from "lookup
  failed".** When every source consulted (OSV, NVD, GitHub) answered but
  none has a severity, the advisory is reported as unscored instead of as an
  enrichment failure. A rate-limited or failed lookup still counts as a
  failure, because it may have missed a published severity. Scoring
  is unchanged (MEDIUM, or HIGH when called). The text report labels it
  `[severity_unpublished]`, the PDF lists it under Data-quality Notes, and its
  warnings collapse into their own summary line.

#### Time bombs explained in every report; PDF reports now list them

- **The text report, PDF report and weekly security issue now say what a
  time bomb is:** any dependency, direct or transitive and not confirmed as
  test-only or outside the build, that is archived upstream or has a CISA
  KEV-listed or CRITICAL CVE. An archived
  module cannot be fixed by updating — it has to be replaced or removed — and
  age alone does not make a time bomb (modules with no recent release are
  counted under Unmaintained).
- **PDF reports now have a Time Bombs section** under Key Findings, listing
  each one's kind, module and detail. Previously the PDF named only the
  headline rule on its cover (`Driver: archived_floor`), not the module
  behind it.
- **The weekly security issue explains its stale-dependency check.** It could
  read "Stale dependencies (>90d): false" next to an archived time bomb — for
  example `github.com/google/go-cmdtest` in 2026-W40. That is not a
  contradiction: the stale check covers direct dependencies that have a newer
  version available, pinned more than 90 days ago, and `go-cmdtest` is
  transitive with no newer release. Both sections of the issue and the job
  summary now carry a note stating their scope, and the renderer has bats
  tests in CI.

#### Standard-library vulnerabilities in JSON and PDF reports

- **JSON and PDF reports now include standard-library vulnerabilities,** which
  only the text report listed before. JSON gains a top-level
  `stdlib_vulnerabilities` array after `dependencies` (omitted when there are
  none); the PDF gains a "Standard Library Vulnerabilities" section before the
  vulnerability ID alias appendix, and that appendix now covers
  standard-library aliases. Entries carry the same evidence as a dependency
  vulnerability (`reachability`, `call_path`, `call_trace`, `called_symbols`,
  EPSS and KEV fields in JSON; severity, fix version, `Reached via:` and
  `Vulnerable symbols called:` in the PDF), except that JSON never sets
  `severity_scored`.
- **All three reports list them in the same order, sorted by advisory ID**,
  instead of govulncheck's finding order. The text report's
  `STDLIB VULNERABILITIES` section now also prints `Reached via:` and, when more
  than one symbol is called, `Vulnerable symbols called:`.
- **They are not scored.** The scorer does not read standard-library
  vulnerabilities, so they are not counted in `summary` and change no risk
  score or the headline.

### Bug Fixes

- **A failed severity lookup on one alias no longer makes the grade Pending when another alias of the same vulnerability
  supplies the severity.** When advisories are merged, `SeverityLookupFailed` is kept only while the merged severity is
  still unknown.
- **A scan that needs a newer Go than unisupply was built with now says so.** govulncheck runs in-process, and the loader's
  "file requires newer Go version go1.27 (application built with go1.26)" error was all a user saw. The scan now stops with
  "this unisupply was built with go1.26.9 and cannot scan code that needs go1.27; rebuild unisupply with go1.27 or
  newer", which is the `vulnerability_scan` Pending reason. New exported `scanner.CheckToolchain(scanGo)` lets gorisk check
  at startup. Only a newer Go minor (language) version is refused: a newer patch release or release candidate of the same
  minor version (go1.27.1 to go1.27.2) loads fine and is scanned.
  A scan that failed (including this refusal) is also named in the report `warnings`, for a module with no dependencies
  too, not only on stderr.
  The v0.7.0 release binaries are built with Go 1.26.9. To scan code that needs go1.27, install unisupply with Go 1.27
  or newer (`go install github.com/unidoc/unisupply/cmd/unisupply@v0.7.0`).
- **The module's own advisories count toward the known-exploited check.** With no CISA catalog (not even a copy under 30
  days old), a called advisory on the module itself with a CVE is now Pending `known_exploited`, like a dependency's, instead
  of a D.

- **`--require-github-token` now fails (exit 3) when GitHub rejects the
  token, and a rejected token is reported as such.** The flag used to check
  only that a token was present. GitHub answers 401 to every request that
  carries a bad token, so every maintainer lookup failed individually, the scan
  exited 0, and the only signal was the same "GitHub API unauthenticated"
  warning a run with no token produces. The token is now validated once, after
  the dependency graph is resolved and before any scanner runs, with a request
  to `api.github.com/rate_limit`; a network error or 5xx is retried twice with
  a short backoff. A rejected token exits 3 under the flag; without it the scan
  warns (`GitHub token rejected (401) — continuing unauthenticated`), records
  the same notice in the report's warnings (so it also shows under
  `--progress none` and in JSON output), and drops the token so the scanners
  really run unauthenticated. The GitHub rate-limit warnings then say the token
  was rejected instead of asking for `GITHUB_TOKEN`. Under the flag, a token
  that could not be validated (a network error, or any response other than 200
  and 401, such as 403, 429 or 5xx) also exits 3, with a different message;
  without the flag it warns and keeps the token. Ctrl-C during the check exits
  as an interrupted run, not as a token failure. `--offline` skips the check,
  and the warning no longer says the requirement is "satisfied". The new
  request is listed in the README network-contract table.
- **The same scan now produces the same report.** Several lists were built
  from Go maps, so their order changed from run to run: the takeover
  candidates in the text, JSON and PDF reports, CI/CD findings (workflow jobs
  and step `env`/`with` secrets), and the CycloneDX `dependsOn` lists and SPDX
  package list. In SPDX, each `SPDXRef-Package-N` ID could point at a
  different module on every run. All of these are now sorted (takeovers and
  SBOM entries by module path, CI jobs by job ID), so SPDX package IDs follow
  module-path order. Fields that are meant to differ per run (timestamps, the
  CycloneDX `serialNumber`, the SPDX `documentNamespace`) are unchanged.
- **Modules from the same GitHub repository now report their own
  sub-dependency count.** Modules such as `foo/bar` and `foo/bar/v2` shared
  one cached maintainer record, so "Pulls in N sub-dependencies" (text) and
  `sub_dependencies` (JSON) showed the same, last-written count for all of
  them, and that count changed from run to run.
- **The takeover list names each repository once**, sorted by owner/repo.
  Several modules from one repository used to produce identical rows.
- **The CI/CD write-all permissions finding names unnamed jobs by their job
  ID.** A job without a `name:` key was reported as "Job '' has write-all
  permissions".
- **Test-only classification could never report a test-only module (#135).**
  It compared `go list all` with `go list -test all`, which list the same
  modules, so no module was ever marked test-only and every test-only discount
  was inactive. For a `go.mod` below go 1.16 it also counted modules used only
  by the tests of your dependencies as production: `gopkg.in/check.v1` drove the
  headline of `spf13/cobra` this way. Modules are now classified from
  `go list -deps ./...` and `-deps -test ./...`.
- **Classification failed outright for repositories that `//go:embed` a
  directory that is not in the checkout.** A build output such as `web/dist` is
  usually gitignored, so a fresh clone made `go list` exit with `pattern
  web/dist: no matching files found` and every dependency went unclassified. The
  listing now tolerates per-package errors that do not hide a module, and a scan
  note names the failing package. Notes are shown apart from the scan
  limitations (text report heading "SCAN NOTES", JSON `notes`) because they do
  not make the results incomplete. Errors that do hide a module (an import no
  module provides, a missing `go.sum` entry) still make that platform
  unavailable instead of producing a wrong answer.
- **Platform-specific dependencies were unclassified (#135).** A module imported
  only on another operating system, such as `mousetrap` on Windows, was in
  neither list on a macOS or Linux host. It is now classified as production and
  its `platforms` are reported.
- **The module named as the p95 headline driver was arbitrary when several
  modules had the same score.** It now follows module-path order, and
  `tied_with` reports the tie.
- **Maintainer data was lost for renamed GitHub repositories.** GitHub answers a
  renamed or transferred repository with a redirect, which the scanner treated
  as an error. It now follows one redirect on `api.github.com` and reports the
  repository under its canonical name.
- **The "maintainer data unavailable" warning blamed a missing token when the
  GitHub API had returned errors.** The warning now says "GitHub API error" (or
  "rate-limited or errored" when both happened), so a user who did set a token
  is not sent after a fix that cannot work.
- **A GitHub 429 without `X-RateLimit-Remaining: 0` was reported as an API
  error.** GitHub sends some 429s, such as secondary rate limits, without that
  header. The maintainer scanner counted a 429 as a rate limit only when the
  header said `0`, so those responses were reported as "GitHub API error" and
  the `GITHUB_TOKEN` hint never appeared. Any 429 now counts as rate-limited. A
  403 still counts only with `X-RateLimit-Remaining: 0`; without it, a 403 is a
  permission error. When a token was used, the rate-limit warning no longer
  asks for `GITHUB_TOKEN`; it says the token's quota or a secondary rate limit
  was reached.
- **Standard-library vulnerabilities depended on the directory unisupply was
  started from.** govulncheck runs with `-C <project>`, but `-C` only moves
  package loading: the Go version it matches standard-library advisories
  against and the GOROOT it makes standard-library file positions relative to
  came from the launch directory. One module reported 13, 65 and 46
  standard-library vulnerabilities from three directories using go1.26.8,
  go1.24.1 and go1.26.0; only the run that matched the project's own toolchain
  (46) was right. unisupply now runs `go env GOVERSION GOROOT` in the project
  directory and passes `GOVERSION` to govulncheck, so the result follows the
  project's toolchain wherever unisupply is run. A `GOVERSION` already set in
  the environment is respected. Standard-library file positions in `call_trace`
  are rebased onto the project's GOROOT (for example `src/sync/once.go`)
  instead of being dropped. If the project's toolchain cannot be resolved,
  govulncheck's previous behavior is kept and the report warns "could not
  resolve the project's Go toolchain (...); standard-library vulnerabilities
  are checked against the Go version of unisupply's working directory". Risk
  scores are not affected: the scorer does not read standard-library
  vulnerabilities.

### Security Patches

- **Built with Go 1.26.9 instead of 1.26.8**, clearing 13 standard-library
  advisories that affect v0.6.0 binaries. govulncheck reports 9 of them as
  reachable from unisupply's HTTP client: GO-2026-6603, GO-2026-6605,
  GO-2026-6607, GO-2026-6608, GO-2026-6610, GO-2026-6611, GO-2026-6612,
  GO-2026-6613, GO-2026-6617. The other 4 are imported or module-level only:
  GO-2026-6599, GO-2026-6600, GO-2026-6604, GO-2026-6609. Building from source
  now needs Go 1.26.9 or newer, and CI tests against Go 1.26.9 and 1.27.1.
- Upgraded `golang.org/x/net` `v0.59.0` → `v0.60.0` (GO-2026-6603,
  GO-2026-6610, GO-2026-6611, GO-2026-6612, GO-2026-6617). unisupply does not
  call the affected HTTP/2 code; it is pulled in through UniPDF's use of
  `x/net/html/charset`.

## [0.6.0] - 2026-09-29

### New Features

- **`--offline`: a scan that makes no outbound requests.** Enforcement is
  structural, not advisory: in-process requests are refused before a socket is
  opened — covering `golang.org/x/vuln` and UniPDF, which bypass the shared
  scanner client — and `go` subprocesses run with `GOPROXY=off`, cleared
  `GOPRIVATE`/`GONOPROXY`/`GONOSUMDB`, and `GOSUMDB=off` so they read only the
  local module cache. Clearing the private-module patterns is required: the
  toolchain matches them ahead of `GOPROXY=off`, so a `GOPRIVATE` entry would
  otherwise permit a direct VCS fetch, and the checksum database falls back to
  contacting its host directly. Combine with `--network-log` to observe every
  refusal. Degraded axes are marked rather than fabricated: the vulnerability
  scan is skipped with a warning naming the missing local vuln DB mirror,
  maintenance reports the count of unmeasured modules, and go.sum verification
  reports `UNKNOWN (offline — verification skipped)` instead of a failure.
  Degraded scans now also print a `SCAN LIMITATIONS` block in text output, so
  an incomplete scan no longer renders identically to a clean one.
  `--offline` is rejected alongside `--trust-index-url` and `--format pdf`
  (both require the network); it warns but proceeds alongside
  `--require-github-token`. A documented air-gapped vuln-DB mirror workflow is
  not yet included, so offline scans report no vulnerabilities.

- **`--network-log`: observable outbound requests.** Prints every outbound
  HTTP request to stderr as `NET <METHOD> <host> <purpose> → <status>
  (<bytes>, <duration>)`, so the network contract documented in the README can
  be verified rather than trusted. Each of the scanner call sites carries an
  explicit purpose label (`maintainer:contributors`, `threatintel:kev`, …);
  traffic from dependencies that bypass the shared client — `golang.org/x/vuln`
  reaching `vuln.go.dev`, UniPDF reaching `cloud.unidoc.io` — is labeled from
  its host. Child-process traffic (`go mod graph`, `go list`, `go mod verify`)
  cannot be intercepted per-request and is reported as a `NET SUBPROCESS`
  lifecycle line. Logging goes to stderr only, so `--format json` output stays
  clean; nothing is installed and no behavior changes when the flag is off.

- **`go.mod` replace/exclude directive audit (Integrity scanner).** Every
  `replace` directive is classified as a version-pin (LOW), local-path
  override (MEDIUM), or redirect to a different module (HIGH); `exclude`
  directives render as INFO findings. A HIGH-severity redirect floors the
  project headline into the HIGH band (`integrity_floor` candidate) and adds
  a `replaced` risk factor to the affected dependency. Fully offline — no
  network calls. New `forbid_replace_redirect` policy rule (enabled in the
  strict preset) fails CI when a redirect replace is present.
- **go.sum completeness check and go.sum verification (Integrity scanner).**
  A project with requirements but no go.sum gets a HIGH `gosum_missing`
  finding; direct dependencies with no go.sum entry get a MEDIUM
  `gosum_incomplete` finding (direct-only by design — module graph pruning
  makes transitive entries legitimately optional; skipped entirely when
  `vendor/modules.txt` is present).
  Checksum verification shells out to `go mod verify` — checking the local
  module cache against the checksums pinned in go.sum, honoring
  `GOPRIVATE`/`GONOSUMDB` — and is reported as `gosum_verified`
  (`"true"`/`"false"`/`"offline"`/`"skipped"`) in all output formats. A
  confirmed mismatch (integrity markers in the verify output) produces a
  CRITICAL `gosum_mismatch` finding and floors the project headline into the
  CRITICAL band; UNKNOWN states — offline mode, cancellation, cold cache
  without network, missing toolchain — are never treated as failures. New
  `require_gosum_verified` policy rule (enabled in the strict preset) fails
  CI on a confirmed mismatch.
- **Pseudo-version pin audit (Integrity scanner).** Every resolved dependency
  pinned to a pseudo-version (`v0.0.0-YYYYMMDDHHMMSS-abcdefabcdef`, including
  the pseudo-version-on-top-of-a-tag form) is flagged using
  `golang.org/x/mod/module.IsPseudoVersion` — fully offline. Direct
  dependencies get MEDIUM severity (+4 per-dependency penalty), transitive
  dependencies get LOW (+2), and confirmed test-only dependencies get INFO
  with no score impact. Distinct from the AI-generated-code scanner's
  `pseudo_version_only` indicator, which fires on zero-tagged-releases-ever
  rather than the currently pinned version — both signals can coexist, and
  their pseudo-version-related contributions sum to at most 5.5 (1.5 from the
  `pseudo_version_only` indicator plus 4 from this bonus); the aigen bonus as
  a whole can be larger. Pseudo-version findings are per-dependency
  risk factors only and never drive the project headline. New
  `forbid_pseudo_versions` policy rule (enabled in the strict preset) fails
  CI on any non-test-only pseudo-version pin.
- **Threat-intel enrichment (EPSS + CISA KEV).** Every CVE now carries EPSS
  (exploitation probability from FIRST.org: `epss_score`, `epss_percentile`,
  `epss_date`) and CISA KEV status (confirmed exploited in the wild: `in_kev`,
  `kev_date_added`, `kev_known_ransomware`). Scoring uses both to refine the
  headline: EPSS ≥ 0.5 promotes a CVE one severity tier, KEV membership forces
  CRITICAL (neither resurrects a CVE dropped by the reachability or test-only
  downgrades). Per-dep scores gain an EPSS bonus (`max_epss × 15`) and any
  KEV-listed CVE floors its dependency at 76/CRITICAL. KEV-listed CVEs appear
  as `kev` entries in TIME-BOMBS, and a hidden-risk warning is emitted when a
  KEV or EPSS ≥ 0.9 CVE was downgraded by static analysis. Adds two network
  endpoints (`api.first.org`, `www.cisa.gov`), both best-effort with 24h
  on-disk caches — threat-intel unavailability never fails a scan.

### Improvements

#### Minimum Go version is now 1.26

- **Building from source requires Go 1.26.** The `go` directive moves from
  1.25.10 to 1.26.8, and release binaries are built with Go 1.26.8. Go 1.25 no
  longer receives upstream security fixes, and the `golang.org/x/crypto` fixes
  listed under Security Patches require Go 1.26. With the default
  `GOTOOLCHAIN=auto`, `go install` on an older Go downloads the required
  toolchain automatically; with `GOTOOLCHAIN=local` it stops with a
  `requires go >= 1.26.8` error. Prebuilt release binaries are unaffected.
- CI now tests against Go 1.26.8 and 1.27.1.

#### PDF reports now use UniPDF v5

- **The archived `github.com/gorilla/i18n` is no longer compiled into the
  binary.** UniPDF v3's line breaking imported it, so every v0.5.0 binary
  shipped code from an archived repository, pinned at a 2015 commit. PDF generation
  moves from `github.com/unidoc/unipdf/v3` v3.69.0 to
  `github.com/unidoc/unipdf/v5` v5.1.0, which no longer depends on it; the
  change is import paths only. Report output is unchanged: on the same scan
  target, six of seven pages have byte-identical content streams, and the
  seventh differs only in the order of the takeover-candidate rows, which
  already varies between runs of the same binary.
- Compiled in: removed `github.com/gorilla/i18n` and
  `github.com/gabriel-vasile/mimetype`; added `github.com/unidoc/typesetting`
  (Unlicense OR BSD-3-Clause, used under BSD-3-Clause) and
  `github.com/h2non/filetype` (MIT). In the module graph only: removed
  `github.com/trimmer-io/go-xmp`; added `github.com/unidoc/go-xmp` and
  `github.com/go-text/typesetting-utils`. UniPDF's own dependencies also move
  (`unidoc/unichart` v0.5.2, `unidoc/freetype` v0.2.5, `unidoc/pkcs7` v0.3.0).

#### Reports: one vulnerability identifier, and one warning per failure mode

- **The Go advisory ID is now the single identifier in text and PDF output.**
  Advisory lines rendered `GO-2026-5026 (CRITICAL) [required] — CVE-2026-39821`
  while the stdlib section rendered `GO-2026-4970 Summary (CVE-2026-39822)` —
  two conventions in one report, with no way to tell which was authoritative.
  Both now carry the `GO-*` ID alone: it is the only identifier govulncheck
  guarantees, since some advisories have no CVE. CVE and GHSA identifiers move
  to one place — a `VULNERABILITY ID ALIASES` section in the text report and an
  "Appendix: Vulnerability ID Aliases" table in the PDF. JSON is unchanged; its
  `aliases` array is the machine contract, and EPSS/KEV lookups are still keyed
  by CVE internally.
- **An advisory is no longer listed as its own alias.** When govulncheck
  reported no aliases the renderer substituted the ID, producing
  `⚠ GO-2026-5932 (UNKNOWN) [required] — GO-2026-5932`. Alias-less advisories
  are simply absent from the glossary.
- **Repeated severity-lookup failures collapse to one line.** A scan of a
  vulnerability-heavy module emitted 21 near-identical
  `severity lookup failed (OSV/NVD/GitHub) for GO-…` warnings, burying every
  warning that was not a repeat. They now render as a single line naming the
  count and the first five IDs, listing each advisory once — the same advisory
  can be reported under two modules, and the repeat must not inflate the count
  or consume a displayed slot. Nothing is lost: each vulnerability keeps its
  own `enrichment_errors` entry in JSON, and a lone failure still prints as
  itself rather than as a summary of one. The collapse is applied in the
  scanner, so the top-level `warnings` array in JSON output carries the
  summary line too; per-vulnerability `enrichment_errors` is unchanged and
  remains the machine contract for which advisories failed enrichment.

#### The network contract is now integration-tested

- **Documentation drift in the network contract fails the build.** A new
  hermetic integration suite (`test/integration/`) parses the host table out of
  README.md § Privacy and network access, records every host the scanners
  actually contact — through the same `http.DefaultTransport` choke point
  `--network-log` uses — and asserts both directions: no host is contacted that
  the table does not document, and no documented row goes unexercised. Coverage
  is asserted per row rather than per host, so the three separate
  `api.github.com` rows (maintainer, resilience, GHSA enrichment) each have to
  be exercised on their own — one GitHub request cannot stand in for the other
  two. Rows that cannot be driven in-process (`vuln.go.dev`, `cloud.unidoc.io`, the
  user-supplied Trust Index URL) each carry a written reason in the test, so a
  newly added row is a failure until someone drives it or explains why it
  cannot be. The hosts the README promises are never contacted directly
  (`sum.golang.org`, `pkg.go.dev`) are asserted uncontacted, a permanent
  red test proves the allowlist check has teeth, the Trust Index client is
  verified to contact only its configured host, and SECURITY.md's prose
  summary is compared against the table in both directions, so a host dropped
  from the README cannot be left behind in the summary. No request leaves the
  machine: the recorder rewrites each request to a local stub server.
- **SECURITY.md now lists the EPSS and KEV hosts** (`api.first.org`,
  `www.cisa.gov`), which were added to the README table with the threat-intel
  scanner but never to the prose summary — the first drift the new test caught.

#### Scoring: unmeasured axes no longer counted as measured

- **An unavailable axis is excluded from the weighting, not scored.** Its weight
  now leaves both the numerator and the denominator, and the surviving weights
  renormalize to 1.0 — the treatment the maintainer axis already received, now
  applied to vulnerabilities (0.40) and maintenance (0.25) as well. Previously a
  skipped vulnerability scan scored the 40% axis as clean, indistinguishable from
  a verified-clean project, and a failed maintenance lookup was scored with a
  hard-coded unknown constant of 30. Depth and maturity are never excludable, so
  the denominator floors at 0.25. An online scan whose vulnerability scan
  *succeeds* is unaffected; one where govulncheck **fails** is now treated as
  unmeasured too, so a CI job with a flaking govulncheck will see the 40% axis
  excluded and the headline reported as `UNKNOWN` where it previously received a
  band. That is deliberate — a failed scan found nothing because it never
  looked — but it is a behavior change for consumers that gate on the level.
  Policy exit codes are unchanged: the preset ceilings (strict 70/50, moderate
  85/70) sit far above the scores a degraded scan can reach.
- **The headline reports `UNKNOWN` when the vulnerability scan did not run.**
  Three of the five headline candidates are CVE-derived and score 0 without
  vulnerability data, which left the headline resting on dependency-graph
  position and version scheme alone — enough to promote UniOffice from LOW to
  MEDIUM in an offline scan that performed no CVE check. `overall_risk_level` is
  now `UNKNOWN` with a new `headline_unscored_reason` field; the numeric score is
  still reported and labelled indicative. Per-dependency `risk_level` is
  unchanged.
- **JSON breakdowns distinguish "nothing found" from "nothing looked."**
  `vuln_score`, `maintenance_score` and `maintainer_score` serialize as `null`
  when the axis was unavailable, alongside new `measured_weight` and
  `excluded_axes` fields. Text reports print effective weights, so the breakdown
  multiplies out to the score it sits next to.
- Project warnings now name every unmeasured axis — maintenance and resilience
  join the existing maintainer warning, and resilience unavailability discloses
  that AI-generated-code detection is disabled with it.
- **Resolver degradations reach the report, not just stderr.** A cold cache makes
  `go mod graph` fail, and the go.mod/go.sum fallback flattens the graph so every
  transitive dependency collapses to depth 1 — which feeds the depth axis
  directly. `go list` failing leaves the test-only classification unavailable for
  every dependency, disabling the test-only discount. Both now appear in
  `warnings` and the `SCAN LIMITATIONS` block.
- **Maintenance failures on online scans are reported too.** Previously only the
  offline branch recorded a warning, so a module-proxy outage produced a report
  that looked complete. The wrapped error is deliberately not carried into the
  report — it embeds a proxy URL, i.e. a module path — so the warning names the
  cause and the scorer supplies the affected module count.
- `scanner.ScanVulns` now returns whether govulncheck actually analyzed the module
  graph. Most govulncheck failures surface as a warning with a nil error, so
  availability could not be inferred from the error alone — a failed scan was
  being scored as clean.
- **AI-generated-code detection reports when it did not run.** Every indicator it
  uses derives from the module's first-release date, so without that date the
  module is unexamined, not cleared — but both outcomes produced `risk_level:
  "none"` with score 0 and were dropped from the results, making an unexamined
  module indistinguishable from a cleared one. `AIGenRisk` gains a
  `data_available` field, `AIGenScanner.ScanAll` returns warnings naming the
  affected module count, and the README no longer lists AI-gen among the scanners
  `--offline` leaves intact (it never worked offline — resilience data, which it
  depends on, comes from the module proxy).

- The CRITICAL verdict text "could be actively exploited" is now
  evidence-gated: it appears only when a CVE is KEV-listed or has EPSS ≥ 0.5;
  otherwise severity-based wording is used.
- PDF reports sort each dependency's vulnerabilities KEV-first, then by EPSS
  descending; text and PDF reports show `[EPSS NN%]` and `[KEV]` badges per
  CVE.

### Bug Fixes

- **SBOMs no longer report the Go version as the project's own version.** The
  CycloneDX root component's `version` and the SPDX root package's
  `versionInfo` were set to the scanned module's `go` directive — a project
  declaring `go 1.25.10` was described as version `1.25.10` — and the SPDX
  `downloadLocation` pointed at a module-proxy URL built from it that does not
  exist. go.mod carries no version for the main module, so both fields are now
  omitted and the SPDX root `downloadLocation` is `NOASSERTION`. The `go`
  directive is kept as a `unisupply:go_version` property on the CycloneDX root
  component. Dependency entries are unchanged, and the output of both formats
  was validated against the CycloneDX 1.5 and SPDX 2.3 JSON schemas.
- **The weekly security workflow now reports reachable vulnerabilities.** It
  ran `govulncheck -format json`, which exits 0 whatever it finds, so the job
  summary's govulncheck badge always read "0 — no vulnerabilities" and a
  reachable vulnerability could never file the weekly issue on its own. On Go
  1.25.10, text mode reported 7 reachable standard-library vulnerabilities
  while the badge showed 0. The exit code is now recovered from the JSON
  findings by `.github/scripts/govulncheck-exit-code.sh`, which has bats tests
  in CI.
- Policy files with unknown or misspelled rule keys are now rejected at load
  time instead of silently ignoring the rule.
- **`low_resilience` no longer fires on missing resilience data.** The risk
  factor was gated on `resilience.Score < 30` without checking
  `DataAvailable`, so a module whose release history could not be fetched —
  leaving the whole struct zero-valued, and its score therefore 0 — was
  flagged as low-resilience on the strength of data that was never collected,
  and charged up to 6 points for it. Both the factor and the bonus now require
  `DataAvailable`, as does the matching explanation line in text reports.
  Affects any scan where the module proxy is unreachable or rate-limits.
- **PDF reports no longer print a literal `##` in CI/CD subheadings.** The
  "CI/CD" and "Build files" subheadings of the CI/CD Risk Assessment section
  rendered as `## CI/CD` and `## Build files` — a Markdown marker the PDF
  printed as text.

### Security Patches

- **Built with Go 1.26.8 instead of 1.25.10**, clearing 12 standard-library
  advisories that affect v0.5.0 binaries. govulncheck reports 7 of them as
  reachable from unisupply's code — GO-2026-5026, GO-2026-5037, GO-2026-5039,
  GO-2026-5856, GO-2026-5972, GO-2026-6090, GO-2026-6218 — and the other 5 as
  imported or module-level only: GO-2026-4970, GO-2026-5038, GO-2026-6088,
  GO-2026-6089, GO-2026-6091.
- Upgraded `golang.org/x/crypto` `v0.53.0` → `v0.57.0` (GO-2026-6303,
  GO-2026-6354, GO-2026-6355, all in `x/crypto/ssh`, which unisupply does not
  import).
- Upgraded `golang.org/x/mod` `v0.37.0` → `v0.41.0` (direct dependency;
  GO-2026-6179, GO-2026-6180 in `x/mod/sumdb`, which unisupply does not import).
- Upgraded `golang.org/x/text` `v0.38.0` → `v0.42.0` (GO-2026-5970) and
  `golang.org/x/image` `v0.43.0` → `v0.46.0` (GO-2026-6222).
- Upgraded `golang.org/x/vuln` `v1.5.0` → `v1.8.0` (direct dependency), and
  `x/net`, `x/tools`, `x/sync`, `x/sys`, `x/term`, `x/telemetry` to current
  releases.
- Self-scan policy gate (`.github/security-policy.json`): 6 violations in the
  2026-09-21 weekly security scan → 0.
  One advisory remains with no upstream fix: GO-2026-5932 (`x/crypto`), which
  govulncheck reports as not reachable from unisupply.

## [0.5.0] - 2026-06-29

Compliance, hardening, and scoring-accuracy release. The focus is making
unisupply trustworthy to adopt: honest output, safe runtime behavior, and a
documented network contract.

### New Features

- **Reachability-aware vulnerability scoring.** Imported-only CVEs are
  downgraded one severity tier in the project headline; required-only CVEs are
  downgraded two tiers. Per-dep weight multipliers: ×0.7 (imported), ×0.3
  (required). Required-only CVEs no longer promote per-dep `risk_level`.
- **Per-CVE `reachability` field** added to JSON output (`called` / `imported`
  / `required`), enabling downstream tooling to filter by call-path evidence.
- **`owner_verified` UniTrust enrichment.** When `--trust-index-url` is used,
  `owner_verified` in JSON output now reflects UniTrust's curated
  `maintainer_verified`; falls back to GitHub org-type check otherwise.
  Consumers that treated `owner_verified` as a synonym for `is_org` should
  update their logic.
- **Graceful shutdown.** SIGTERM / SIGINT cancel all in-flight scanner requests
  cleanly; no partial output is written on interrupt.
- **GitHub rate-limit handling.** 403 / 429 responses from `api.github.com`
  are treated as transient errors with jittered backoff; scans no longer abort
  on rate-limit bursts.
- **PDF-without-key notice.** When `--format pdf` is used without
  `UNIDOC_LICENSE_API_KEY`, a message is printed to `stderr` naming
  `cloud.unidoc.io` and suggesting `--format text` for fully offline, keyless
  output. The generated PDF will include a watermark without a key.

### Improvements

#### Scoring & output

- Risk headline now uses `max(severity_adjusted, p95_dep_risk, archived_floor,
  cve_floor)` instead of the mean. Projects with reachable CVEs or archived
  deps will see higher scores; clean projects are unaffected.
- Maintainer risk score for a single-maintainer module is reduced 50 → 25 when
  UniTrust has verified the maintainer's identity (`owner_verified: true`).
- Scoring iteration order is now deterministic — `worst_cve_id` is reproducible
  across same-input runs.
- Maintainer scanner activity classification quantized to scan-start UTC day;
  GitHub API responses are disk-cached with a 24h TTL.

#### Safety story & documentation

- **Network transparency contract.** `README.md § Privacy and network access`
  lists every external host unisupply may contact, what is sent, when, and how
  to disable it — including `cloud.unidoc.io` (UniDoc metered license API,
  PDF only). `SECURITY.md` carries a matching summary.
- **EULA disclosure.** `README.md` now prominently notes that `pkg/report/pdf`
  depends on UniPDF (commercial EULA); all other packages are Apache 2.0.
- `go install` path documented in `README.md` with a pinned version example.

#### License compliance

- **`NOTICE` file** with Apache 2.0 §4(d) upstream attributions for `pflag`,
  `x/term`, `x/vuln`, and `yaml.v3`. Added `THIRD_PARTY_LICENSES.md`
  recording the audit date and per-dep findings.
- **License drift CI job** (`license-check`). Runs `go-licenses csv` on every
  PR; fails if any unlisted non-permissive transitive dep appears. `go-licenses`
  is pinned to a known-good commit hash.
- **Bats test suite** for `check-licenses.sh`, covering NOTICE-drift detection.
- **`CODE_OF_CONDUCT.md`** (Contributor Covenant v2.1).

#### Security controls & CI

- **Trust Index SSRF defense.** `--trust-index-url` now requires `https` for
  all non-loopback hosts. RFC1918, link-local (`169.254/16`), and IPv6
  ULA/link-local addresses are rejected at startup unless
  `--trust-index-allow-private` is explicitly set. Resolved IPs are pinned at
  dial time via a custom `DialContext`, preventing DNS-rebinding attacks.
- **CodeQL analysis** workflow (daily schedule + push/PR trigger).
- **Dependabot** configuration for Go modules and GitHub Actions.
- `goimports` pinned to `v0.44.0` in CI (was unpinned, flagged by own CI/CD
  scanner).
- GitHub Actions upgraded to Node 24 runtime.

### Bug Fixes

- Semver comparison bug in the vulnerability finder caused some CVE version
  range checks to be evaluated incorrectly; govulncheck scan failures are now
  surfaced rather than silently dropped.
- Scan output accountability: archived dependency status is now backfilled from
  the maintenance scanner into the per-dep record so text and JSON reports are
  consistent.
- Output accuracy: several per-dep fields (`is_archived`, `is_deprecated`,
  `last_release`) were missing or stale in edge cases; corrected.
- `MaintenanceScanner` error count now displayed as "N of M checked" instead of
  a bare count, preventing confusion when some deps are unreachable.
- Policy conflict: using both `--policy` and `--policy-preset` together now
  prints a clear warning instead of silently preferring one.
- Runtime safety: `govulncheck` scan failures, context cancellations, and
  `go list` errors are propagated as diagnostics rather than swallowed.

### Security Patches

- `golang.org/x/vuln` bumped `v1.3.0 → v1.4.0`.

## [0.4.0] - 2026-05-08

First public release, production-ready for supply chain enforcement in CI/CD pipelines.

### New Features

#### Scanners

- **Vulnerability** — detects known CVEs across all direct and transitive
  dependencies using the Go vulnerability database (`vuln.go.dev`) with
  call-graph-aware reachability via `golang.org/x/vuln`.
- **Maintenance** — flags stale releases (>1 yr, >2 yr), archived repositories,
  and deprecated modules via the Go Module Proxy.
- **Maintainer** — evaluates GitHub contributor activity, bus factor, and
  organization verification status; uses `GITHUB_TOKEN` when present.
- **Typosquatting** — Levenshtein-distance comparison against ~75 well-known
  Go modules with confidence scoring.
- **Resilience** — scores release cadence, governance file presence
  (`SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`), and
  version-scheme consistency on a 0–100 sub-scale.
- **AI-generated code** — flags modules matching supply-chain-attack patterns:
  very few releases, anonymous single maintainer, generic naming, no governance
  files.
- **CI/CD pipeline audit** — inspects `.github/workflows/*.yml` for unpinned
  action references, over-broad `permissions: write-all`, and secret-exposure
  patterns (`echo $SECRET`, `curl … $TOKEN`).
- **Build file** — detects unpinned Docker `FROM` images (`:latest`, no digest)
  and `curl | bash` / `wget | sh` patterns in `Dockerfile`, `Makefile`, and
  shell scripts.
- **Trust Index** — `--trust-index-url` enriches reports with curated trust
  scores and stewardship data from a
  [unitrust](https://github.com/unidoc/unitrust) instance.

#### Reporting & Policy

- **Weighted composite risk score** — 0–100 per dependency:
  `Vuln×0.40 + Maint×0.25 + Depth×0.15 + Maintainer×0.10 + Maturity×0.10`,
  with typosquat (+0–20), AI-gen (+0–15), and low-resilience (+0–6) penalties.
  Bands: LOW · MEDIUM · HIGH · CRITICAL.
- **Policy engine** — built-in `strict` and `moderate` presets plus custom
  JSON policies (`max_risk_score`, `max_overall_score`, `no_critical_vulns`,
  `no_single_maintainer`, `no_unmaintained_months`, `no_archived`,
  `no_typosquatting`, `max_ci_score`, `blocked_modules`, `allowed_modules`).
  Exits `2` on violation for CI fail-fast.
- **Output formats** — colored terminal text, JSON, enterprise PDF (UniPDF +
  UniChart), CycloneDX 1.5 SBOM, and SPDX 2.3 SBOM.
- **CLI** — `pflag`-based interface with per-scanner toggles, `--min-risk`
  filtering, `--policy` / `--policy-preset`, `--format`, `--output`,
  `--scan-ci`, `--scan-workflows`, and `--verbose`.

### Improvements

#### Release pipeline & security controls

- **Release pipeline** — SSH tag-signature verification against
  `.github/allowed_signers`, version-parity gate, 5-platform cross-compile
  (`linux`, `darwin`, `windows` × `amd64`/`arm64`), `SHA256SUMS`, dual SBOM
  generation, and draft GitHub Release creation on every signed tag push. (#3)
- **Trust anchor** — `.github/allowed_signers` populated with the real
  maintainer SSH signing key; `CODEOWNERS` narrowed to named maintainers so
  any trust-anchor change requires explicit approval. (#14)
- **Weekly security workflow** — `govulncheck`, `gosec`, `unisupply` self-scan
  (moderate preset), and 90-day staleness check; auto-files one GitHub issue
  per ISO week when any gate trips. (#6, #18)
- **SHA-pinned CI actions** — all `actions/*` references pinned to commit SHAs
  so the self-scan does not flag the project's own pipelines. (#6)

#### Code quality & developer experience

- **Centralized version constant** — single source of truth in
  `internal/version`; supports semver lifecycle suffixes (`-dev`, `-alpha.N`,
  `-beta.N`, `-rc.N`) and `ldflags`-injected `Commit` / `BuildDate` at build
  time. (#13)
- **Test coverage** — unit suites for all packages plus an integration suite
  exercising the full scan pipeline against embedded fixture data. (#1, #4, #13)
- **Deterministic SBOM output** — dependency ordering stabilized for
  reproducible builds. (#2)
- **`gosec` static analysis** — added to `golangci-lint`; production file-read
  callsites annotated with justified `#nosec G304`. (#6)
- **Documentation** — `README.md`, `CONTRIBUTING.md`, `SECURITY.md`,
  `RELEASING.md`, and `examples/` with annotated policy files and a ready-to-use
  CI workflow. (#11, #12, #15)

### Bug Fixes

- Fixed `security.yml` gosec step that required GitHub Advanced Security
  (unavailable on public repos); reworked to inline findings. (#8)
- Fixed `git` commands in `security.yml` that failed on the workflow runner. (#9)
- Fixed `verify-version-parity` action grep targets after the version constant
  was moved from `cmd/` and `pkg/report/text.go` to `internal/version`. (#16)

### Security Patches

- Upgraded `golang.org/x/vuln` `v1.1.4` → `v1.3.0` (direct dependency). (#17)
- Upgraded transitive `golang.org/x` dependencies to clear **12 CVEs** reported
  by `govulncheck`: `x/net` `v0.35.0` → `v0.53.0`, `x/crypto` `v0.33.0` →
  `v0.50.0`, `x/image` `v0.24.0` → `v0.39.0`. (#17)
- Self-scan risk score: 26/100 (MEDIUM) → 21/100 (LOW); CVE count: 12 → 0. (#17)
- Policy engine always exits non-zero on violation — never fails silently.
- All GitHub API calls use `GITHUB_TOKEN` when present to prevent
  unauthenticated rate-limit abuse.

[Unreleased]: https://github.com/unidoc/unisupply/compare/v0.10.0...HEAD
[0.10.0]: https://github.com/unidoc/unisupply/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/unidoc/unisupply/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/unidoc/unisupply/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/unidoc/unisupply/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/unidoc/unisupply/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/unidoc/unisupply/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/unidoc/unisupply/releases/tag/v0.4.0
