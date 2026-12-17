# Using unisupply on your Go repository

This guide walks through scanning a Go module, reading the result, fixing what it finds and turning the result into a
CI gate. It is written for unisupply v0.10.0. For how the letter is decided, see [Grading](grading.md); for what each
scanner checks, see [Scanners](scanners.md).

The examples scan [gin](https://github.com/gin-gonic/gin) v1.12.0. They were run on 2026-12-16. Advisory data changes
every day, so your numbers, advisory IDs and fix versions will differ.

## 1. First scan, locally

### Install

Pin a version. A pinned install gives you the same grading rules on every machine.

```bash
go install github.com/unidoc/unisupply/cmd/unisupply@v0.10.0
```

This builds from source, so it needs Go 1.26 or newer: v0.10.0's `go.mod` says `go 1.26.11`. With the default
`GOTOOLCHAIN=auto` the `go` command downloads a new enough Go 1.26 release when yours is older. With `GOTOOLCHAIN=local` your own Go
must be at least 1.26.11. A first build on a cold cache takes about a minute.

Or download a prebuilt archive from the [release page](https://github.com/unidoc/unisupply/releases/tag/v0.10.0). The
assets are `unisupply-0.10.0-{linux,darwin}-{amd64,arm64}.tar.gz` and `unisupply-0.10.0-windows-amd64.zip`. Check the
download against `SHA256SUMS`, then ask GitHub whether the file is the one attached to the release. The
`verify-asset` command needs `gh` 2.81.0 or newer:

```bash
gh release download v0.10.0 -R unidoc/unisupply \
  -p 'unisupply-0.10.0-linux-amd64.tar.gz' -p SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS      # macOS: shasum -a 256 --check --ignore-missing SHA256SUMS
gh release verify-asset v0.10.0 unisupply-0.10.0-linux-amd64.tar.gz -R unidoc/unisupply
tar -xzf unisupply-0.10.0-linux-amd64.tar.gz
./unisupply-0.10.0-linux-amd64/unisupply --version
```

The archive holds a folder `unisupply-0.10.0-<os>-<arch>/` with the `unisupply` binary, `LICENSE` and `README.md`.

### Set a GitHub token

Set `GITHUB_TOKEN` in the environment. Maintainer data and archived flags come from the GitHub API, and a token lets
the scan read them. Do not pass the token with `--github-token`: a flag value shows in the process list, and the
flag's own help says to prefer the environment variable. Section 3 shows what changes without a token.

### Scan

From the module's root directory:

```bash
unisupply ./
```

The text report goes to the terminal. A scan exits 0 whatever the letter, unless you give it a policy (section 3). If
you write the report to a file or pipe it, add `--no-color`: the color codes are written to a pipe too.

### Read the result

The report starts with the letter and the reason for it. This is the top of the report for gin v1.12.0, trimmed:

```text
unisupply v0.10.0 — Go Supply Chain Risk Assessment
by UniDoc (unidoc.io)

Project: github.com/gin-gonic/gin
Dependencies: 15 direct, 41 transitive (56 total, 176 graph edges)

═══════════════════════════════════════════════════
SUPPLY-CHAIN GRADE: F
  Decided by: golang.org/x/net (score 95) — called critical GO-2026-6612 (90); +5: fix for GO-2026-6612 available 68 days
  Next step: go get golang.org/x/net@v0.64.0 (clears 17 advisories; the letter would be D)
═══════════════════════════════════════════════════

GRADE TABLE (worst first)
  MODULE                                  VERSION  GRADE  SCORE  UPKEEP      REASON
  golang.org/x/net                        v0.51.0  F         95  active      called critical GO-2026-6612 (90); +5: fix for GO-2026-6612 available 68 days
      GO-2026-6612  severity CRITICAL, tier called, counted
        Fixed in: v0.60.0
        Response: Fix available for 68 days; the graded version still requires the affected golang.org/x/net version. The fix requires Go 1.26.0 or newer; this module supports Go 1.25.0, so taking it raises the minimum Go version.
        History: Not enough response history.
        VEX: affected
        Condition: reached through golang.org/x/net/http2.responseWriter.Flush
...
  golang.org/x/text                       v0.34.0  D         54  active      imported high GO-2026-5970 (49); +5: fix for GO-2026-5970 available 154 days
...
  github.com/quic-go/quic-go              v0.59.0  C         50  active      called medium GO-2026-5676 (45); +5: fix for GO-2026-5676 available 161 days
```

What to read:

| Line | Meaning |
| ---- | ------- |
| `SUPPLY-CHAIN GRADE` | One letter, A to F. It is the letter of the worst row. |
| `Decided by` | The row that set the letter, its score and the arithmetic: the worst finding (`called critical ... (90)`) plus what was added (`+5: fix ... available 68 days`). |
| `Next step` | The one upgrade that improves the letter most, the number of advisories it clears and the letter you would get. It is absent when no upgrade would help. |
| `GRADE TABLE` | The rows, worst first (the module itself is a row too). Rows graded A with nothing found are only counted; `--verbose` lists them. Each finding shows its tier (`called`, `imported`, `graph_only`), whether it `counted` and the fix version. |

The scores (95, 54, 50) are policy values that pick a band. They are not a measurement; see
[One score per row](grading.md#one-score-per-row).

### When there is no letter: Pending

When a check that the letter needs did not run, there is no letter. The report says Pending, and names the check. This
is gin scanned with `--offline`, which skips the vulnerability scan:

```bash
unisupply ./ --offline
```

```text
═══════════════════════════════════════════════════
SUPPLY-CHAIN GRADE: PENDING
  Why: the vulnerability scan did not run: offline — vulnerability scan skipped (no local vuln DB mirror configured)
  Check that did not run: vulnerability_scan
═══════════════════════════════════════════════════
```

Pending means no result. It does not mean a pass. A timeout, a scan that needs a newer Go than unisupply was built with
and a missing maintenance record can all cause it. The full list is in [Pending](grading.md#pending). The exit code
depends on the cause. When the scan ran but a check was skipped or missing (`--offline`, a missing maintenance
record), `scan_status.status` is `pending` and, without a policy, the scan exits 0. When the scan failed or did not
finish (a newer Go, an unreachable vulnerability database, a timeout), `scan_status.status` is `failed` or
`interrupted` and the scan exits 4, unless a policy rule fails first (exit 2; `max_grade` without `allow_pending`
fails on a Pending grade). Section 3 shows how a gate handles both.

### Read the result in a script

`--format json` writes the same result as data:

```bash
unisupply ./ --format json --output unisupply.json
```

| Field | Value |
| ----- | ----- |
| `grade.letter` | `"A"` to `"F"`. Absent when the grade is Pending. |
| `grade.pending` | `{"check": ..., "reason": ...}` when Pending. Absent when there is a letter. |
| `grade.deciding` | `{"module": ..., "reason": ..., "score": ...}`, the row that decided the letter. Absent when Pending. |
| `grade.next_step` | `{"module", "version", "command", "clears", "letter_after", "score_after"}`. Absent when no upgrade would change the letter. |
| `scan_status.status` | `complete`, `pending`, `interrupted` or `failed`. Treat anything but `complete` as no result. |

For example, with `jq`:

```bash
jq -r '.grade.letter // "pending"' unisupply.json      # F
jq -r '.grade.next_step.command' unisupply.json        # go get golang.org/x/net@v0.64.0
jq -r '.scan_status.status' unisupply.json             # complete
```

The full `grade` object is described in [JSON](grading.md#json).

## 2. Fixing what it finds

Run the `Next step` command, then scan again. For gin, the first step is the upgrade named above:

```bash
go get golang.org/x/net@v0.64.0
unisupply ./
```

```text
SUPPLY-CHAIN GRADE: C
  Decided by: github.com/quic-go/quic-go (score 37) — imported medium GO-2026-5676 (32); +5: fix for GO-2026-5676 available 161 days
  Next step: go get github.com/quic-go/quic-go@v0.59.1 (clears 1 advisory; the letter would be A)
```

The letter went from F to C, better than the D the first step predicted. The prediction is for that one module. Here
`go get` also moved `golang.org/x/text` (and two other `golang.org/x` modules) and raised the `go` directive in
`go.mod` from 1.25.0 to 1.26.0, and the `x/text` row was a D too. The second step:

```bash
go get github.com/quic-go/quic-go@v0.59.1
unisupply ./
```

```text
SUPPLY-CHAIN GRADE: A
  Decided by: github.com/json-iterator/go (score 10) — archived dependency (test-only or not compiled in) (10)
```

An A still names a deciding row. Rows between 0 and 10 are A. See [What would change the letter](grading.md#what-would-change-the-letter)
for how the step is chosen and when it is absent.

### Why the letter may not reach A

| Cause | What to do |
| ----- | ---------- |
| **An archived or deprecated module.** It counts in the grade: 20 for a dependency, 35 for the module itself, 10 when it is test-only or not compiled in. Upkeep alone reaches C at most, never D or F. See [Upkeep score](grading.md#upkeep-score). | An upgrade cannot fix it. Replace the module or remove it. |
| **A fix that needs a newer Go.** The finding's `Response` line says so: "The fix requires Go 1.26.0 or newer; this module supports Go 1.25.0, so taking it raises the minimum Go version" (gin shows it). The grade does not change for that; the fix exists. See "A fix that needs a newer Go" in [Pending](grading.md#pending). | Decide whether to raise your minimum Go version. |
| **A graph-only finding.** The vulnerable package is in the module graph but your build never imports it. It is listed (`graph_only`, `shown, not graded`) and not graded. See [Vulnerability score](grading.md#vulnerability-score). | Nothing to fix for the letter. |
| **The standard library.** Its findings are listed in a `STDLIB VULNERABILITIES` section, not graded, because they follow the Go toolchain that runs the scan. `--grade-stdlib` lets them decide the letter. See "The standard library" in [Pending](grading.md#pending). | Update Go. With `--grade-stdlib` the next step is a toolchain line. |
| **Grace.** A finding whose fix is under 14 days old is not counted yet. gin's report says: "Fix is 7 days old: it counts toward the letter from 22 December." See [Grace for a fresh fix](grading.md#grace-for-a-fresh-fix). | Plan the upgrade: the letter gets worse on that day. |

For the standard library, the gin copy after both steps (an A) becomes an F with `--grade-stdlib`:

```bash
unisupply ./ --grade-stdlib
```

```text
SUPPLY-CHAIN GRADE: F
  Decided by: stdlib (score 95) — called critical GO-2026-6612 (90); +5: fix for GO-2026-6612 available 68 days
  Next step: go get toolchain@go1.26.12 (clears 53 advisories; the letter would be A)
```

### Letters move with the date

A letter can change with no change to your code or to the advisory. A fix counts from day 14 after its release, and a
row with a counted finding whose fix is 60 days old gets +5 ([Overdue fixes](grading.md#overdue-fixes)). So a clean
scan today can be a worse letter next week. Scan on a schedule as well as on pull requests, for example weekly.

## 3. Choosing a gate

Without `--policy` or `--policy-preset` the exit code ignores the grade: gin's F exits 0. To fail a build on the grade,
give the scan a policy.

### Exit codes

| Code | Meaning |
| ---- | ------- |
| 0 | Success. Without a policy this includes a grade of F, and a Pending grade whose `scan_status.status` is `pending`. A Pending grade from a scan that failed or was interrupted exits 4. A module with no dependencies prints "No dependencies found" and writes no report. |
| 1 | Runtime error: I/O failure, parse error, no `go.mod`. With `--format json` a JSON file is still written, with `scan_status` (for no `go.mod`: status `failed`, reason `no_go_mod`) and the error, and no grade. An invalid policy file also exits 1; the full report, with the grade, is written first. |
| 2 | Policy violation: one or more rules failed. A scan that is also failed or interrupted exits 2, not 4. A command-line error, such as an unknown flag, also exits 2, before any scan. |
| 3 | Token precondition failure: `--require-github-token` is set and the token is missing, rejected or could not be validated. |
| 4 | The scan failed or was interrupted and the report was still written. `scan_status.status` is `failed` or `interrupted`, with the reason in `scan_status.reason` and whether a retry can help in `scan_status.kind` (`transient`, `permanent`, `too_large`). A policy with `allow_pending` does not change it. |

Policy violations are printed to stderr. With `--output`, the report is still written when the exit code is 2.

### Presets and a custom `max_grade`

| Policy | Rules |
| ------ | ----- |
| `--policy-preset moderate` | `max_grade` C, `no_critical_vulns`, `no_archived` |
| `--policy-preset strict` | `max_grade` B, `no_critical_vulns`, `no_single_maintainer`, `no_unmaintained_months` 24, `no_archived`, `no_typosquatting`, `max_ci_score` 50, `forbid_replace_redirect`, `require_gosum_verified`, `forbid_pseudo_versions` |
| `--policy file.json` | Your rules. [`examples/policy-custom.md`](../examples/policy-custom.md) describes every field. |

A preset can fail on an A, because the letter is only one of its rules. The gin copy after both steps is an A. Moderate
failed it with exit 2, on archived dependencies:

```text
FAIL: 2 policy violation(s) found.

  1. [no_archived] github.com/json-iterator/go: repository is archived
  2. [no_archived] gopkg.in/yaml.v3: repository is archived
```

Strict failed it with 13 violations, among them `no_single_maintainer` and `no_unmaintained`.

To gate on the letter alone, write a policy with `max_grade`. The value is the worst letter allowed: `"C"` fails D and F.

```json
{ "max_grade": "C" }
```

```bash
unisupply ./ --policy policy.json
```

On the gin copy after both steps (an A) this prints `PASS: All policies satisfied.` and exits 0. On the original gin (an F) it exits
2:

```text
FAIL: 1 policy violation(s) found.

  1. [max_grade] golang.org/x/net: grade F is worse than the maximum C: called critical GO-2026-6612 (90); +5: fix for GO-2026-6612 available 68 days
```

### Pending in a gate

A gate must treat Pending as "no result", never as a pass. `max_grade` does that: a Pending grade fails it (exit 2),
unless the policy sets `allow_pending`. A policy **without** `max_grade` does not look at the grade, so Pending passes
it. These are `--offline` runs of gin, which are Pending:

| Policy | Exit | Printed |
| ------ | ---- | ------- |
| none | 0 | |
| `{"no_critical_vulns": true}` | 0 | `PASS: All policies satisfied.` |
| `{"max_grade": "C"}` | 2 | `[max_grade] the grade is Pending (...), so it cannot be checked against maximum C` |
| `{"max_grade": "F"}` | 2 | `[max_grade] the grade is Pending (...), so it cannot be checked against maximum F` |
| `{"max_grade": "C", "allow_pending": true}` | 0 | `PASS (1 warning): All policies satisfied except what is listed below.` |

So always set `max_grade` in a gate, at least `"F"`: `{"max_grade": "F"}` fails nothing but a Pending or missing
grade. Use `allow_pending` only when the gate must not break on a network or database outage, and keep a scheduled scan
that looks at Pending. A pass with `allow_pending` is never silent: it prints the warning.

`allow_pending` only lets the policy pass. When the scan itself failed, for example because the vulnerability database
could not be reached, unisupply still exits 4 after the policy passes (`scan_status.status` is `failed`). A gate that
must not break on an outage has to treat that exit code too: pass it only when `scan_status.status` is `failed` and
`scan_status.kind` is `transient`. The
workflow in section 4 does this. A policy violation exits 2 before the exit 4, so this cannot hide one.

### Why a token matters for a gate

Archived flags come from the GitHub API. Without a token GitHub allows 60 requests an hour, so a project with more than
a few GitHub-hosted modules can end up with archived flags that could not be read. The scan still gives a letter, and
then:

* the unread modules are listed in `grade.archived_unread`, only when the flag could change the letter (in practice an
  A that one archived dependency would make a B);
* a `max_grade` equal to the letter fails while that list is not empty, because one band worse would fail; a looser
  maximum passes with a warning that says to set `GITHUB_TOKEN`.

See [Pending](grading.md#pending) for the rule. Two flags make the token a requirement:

* `--require-github-token` exits 3 before the scan when there is no token. Without `GITHUB_TOKEN`:

  ```text
  Error: github token precondition failed: --require-github-token is set but no GitHub token was provided (set --github-token or GITHUB_TOKEN)
  ```

  No report is written.
* `--strict-archived` makes a flag that could not be read turn the grade Pending instead of grading on what is known.

## 4. GitHub Actions without the action

The recipe is [`examples/ci-integration.yml`](../examples/ci-integration.yml). Save it as
`.github/workflows/supply-chain.yml`. It needs no secret beyond the workflow's own `GITHUB_TOKEN`, and it pins
unisupply v0.10.0.

### What it does

| Step | What it does and why |
| ---- | -------------------- |
| Triggers | Pull requests that change `go.mod`, `go.sum` or the workflow file; pushes to the default branch; a weekly schedule, because letters move on day 14 and day 60 after a fix with no code change; a manual run. |
| Checkout, Set up Go | `go-version-file: go.mod` puts your Go on `PATH`. unisupply runs `go mod graph` and `go list` on your module. |
| Install unisupply | Downloads the release archive for the runner's architecture (`linux` amd64 or arm64), checks it against `SHA256SUMS`, runs `gh release verify-asset`, and adds it to `PATH`. A missing `SHA256SUMS` entry fails the step. |
| Cache | Restores `~/.cache/unisupply` (maintainer and advisory data) at the start, under a key that changes every day, and saves it again before the gate (a hit on today's key is not saved again). A failing gate still keeps the data. It saves GitHub API calls. |
| Scan | Writes the JSON report and a CycloneDX SBOM, evaluates the policy, and saves the exit code. The step succeeds whatever the scan's exit code, so the steps after it run; it fails before the scan only when `ALLOW_PENDING` is `"true"` and `UNISUPPLY_POLICY` is not a JSON object or `jq` is missing. The token is passed only in the environment. |
| Text report | A second scan on the warm cache, for people to read. It is uploaded and never gates. v0.10.0 cannot write the text and the JSON report from one scan. |
| Job summary | Renders the letter (or Pending and its reason, or that the scan failed), the deciding row, the next step and the rows worse than A (at most 20) from the JSON with `jq`. Scan-derived text is escaped, and the summary is cut below the 1 MiB limit. A module with no dependencies has no report, and the summary says so. |
| Upload reports | Uploads the JSON, the SBOM and the text report, also when the gate fails. |
| Gate | Runs last and fails the job with the scan's exit code (the message names its meaning). With exit 0 it still fails when the grade is Pending, unless `ALLOW_PENDING` is `"true"` (then it warns). With `ALLOW_PENDING: "true"`, exit 4 from a failed scan with `scan_status.kind` `transient` warns instead of failing. Exit 0 with no report (a module with no dependencies) passes with a notice. |

The policy already fails a Pending grade through `max_grade` (section 3). With `ALLOW_PENDING: "true"` the Scan step
adds `"allow_pending": true` to `UNISUPPLY_POLICY`, so the policy warns instead. The Gate step's check also covers a
policy that has no `max_grade`.

unisupply still exits 4 when the scan failed, even when the policy passed. With `ALLOW_PENDING: "true"` the Gate step
passes that exit, with a warning, only when `scan_status.status` is `failed` and `scan_status.kind` is `transient`: the
vulnerability database could not be reached (`vulndb_unreachable`), a module download failed on a network error or a
network timeout (`module_fetch`), a service rate-limited the scan (`rate_limited`), or the scan child was killed or ran
out of memory (`scan_killed`, `out_of_memory`). A scan that ran out of time (`scan_deadline`) or was interrupted, a
project that needs a newer Go and every other permanent failure still fail the job with exit 4, and so does a missing
report. A policy violation exits 2 before the exit 4, so `ALLOW_PENDING` cannot hide one.

The summary for gin v1.12.0 (from the scan in section 1) reads:

```markdown
## unisupply grade: F

Decided by: `golang.org/x/net`, score 95, called critical GO-2026-6612 (90); +5: fix for GO-2026-6612 available 68 days

Next step: `go get golang.org/x/net@v0.64.0`, clears 17 advisories, the letter would be D

| Module | Version | Letter | Score | Reason |
| --- | --- | --- | --- | --- |
| `golang.org/x/net` | v0.51.0 | F | 95 | called critical GO-2026-6612 (90); +5: fix for GO-2026-6612 available 68 days |
| `golang.org/x/text` | v0.34.0 | D | 54 | imported high GO-2026-5970 (49); +5: fix for GO-2026-5970 available 154 days |
| `github.com/quic-go/quic-go` | v0.59.0 | C | 50 | called medium GO-2026-5676 (45); +5: fix for GO-2026-5676 available 161 days |

Scan exit code: 2. The JSON report, the SBOM and the text report are in the job artifact.
```

### What to change

* **Version:** `UNISUPPLY_VERSION` in the job's `env`. The Install step builds the archive name from it and checks the
  archive against that release's `SHA256SUMS`.
* **Policy:** `UNISUPPLY_POLICY` holds the policy as JSON. Change the letter, or replace the file the Scan step writes
  with `--policy your-file.json` or `--policy-preset moderate`. Keep `max_grade` in any policy. The moderate preset
  also fails on archived dependencies, even on an A.
* **Default branch:** `branches: [main]` under `push`.
* **A module in a subdirectory:** set `defaults.run.working-directory` for the job, give `setup-go` the path
  `sub/go.mod`, and prefix the three upload paths and the `paths:` filter with `sub/`.
* **Pending:** set `ALLOW_PENDING: "true"` only when the job must not break on a network or database outage, and keep a
  scheduled run that someone reads. The Scan step adds `"allow_pending": true` to `UNISUPPLY_POLICY` for you, and the
  Gate step passes a transient scan failure (exit 4) with a warning; a scan that ran out of time or was interrupted,
  and a permanent failure, still fail. With
  `--policy your-file.json`, put `"allow_pending": true` in your file as well. A preset cannot take it: copy the
  preset's rules (section 3) into a file instead.

### Cautions

* **Do not make the workflow a required status check as it is.** The `pull_request` `paths:` filter means it does not
  run on other pull requests, and a required check that never runs leaves those pull requests waiting. Drop the filter
  if you want it required.
* **A pull request that changes only code is not scanned.** The `paths:` filter runs the scan only when `go.mod`,
  `go.sum` or the workflow file changes. Code can change the letter too: a pull request that starts calling a
  vulnerable function that was only imported before can move the letter from C to D, and that shows only on the push
  after the merge. Drop the filter to scan every pull request.
* **The workflow token is limited per repository.** A large module tree, or many jobs that share one repository, can use
  the GitHub API allowance up. The daily cache helps. For large trees, store a token from a GitHub App or a personal
  access token as a repository secret, and pass it as `GITHUB_TOKEN` in the Scan and Text report steps.
* **unisupply v0.10.0 was built with Go 1.26.11.** A project whose `go.mod` needs a newer Go minor version (for
  example 1.27) gets a Pending grade for `vulnerability_scan`, with the reason "this unisupply was built with go1.N.x
  and cannot scan code that needs go1.M; rebuild unisupply with go1.M or newer". Pin a newer unisupply release when one
  exists. See [Pending](grading.md#pending).

## 5. With the action

A GitHub Action is planned. Until it ships, use section 4.

## 6. Other CI systems

Every CI system needs the same four steps: install a pinned version, run the scan with `--format json --output`, keep
the JSON as an artifact, and fail the job on the exit code. Provide the token as a secret variable named
`GITHUB_TOKEN`, never on the command line.

### GitLab CI

```yaml
unisupply:
  image: golang:1.26
  variables:
    GOBIN: "$CI_PROJECT_DIR/.bin"
  script:
    - go install github.com/unidoc/unisupply/cmd/unisupply@v0.10.0
    - .bin/unisupply ./ --format json --output unisupply.json --policy-preset moderate --no-color
  artifacts:
    when: always
    paths:
      - unisupply.json
```

The job fails on a non-zero exit code, and `when: always` uploads the JSON when it does. Add `GITHUB_TOKEN` as a masked
CI/CD variable. The `go install` needs Go 1.26.11 or newer, as in section 1. The official `golang` images set `GOTOOLCHAIN=local`
(the `golang:1.26` Dockerfile in `docker-library/golang`, at Go 1.26.12 when this guide was written), so the image's own
Go must be new enough: pull a fresh image, or add `GOTOOLCHAIN: auto` under `variables` to let `go` download one.

### Plain shell

```sh
#!/bin/sh
# Scan, keep the reports, then fail on unisupply's exit code.
# GITHUB_TOKEN must be set in the environment.
set -eu

export GOBIN="$PWD/.bin"
go install github.com/unidoc/unisupply/cmd/unisupply@v0.10.0

mkdir -p reports

set +e
"$GOBIN/unisupply" ./ \
  --format json --output reports/unisupply.json \
  --policy-preset moderate \
  --progress plain --no-color
rc=$?
set -e

echo "unisupply exited with $rc"
exit "$rc"
```

`set +e` and `rc=$?` keep the script from stopping at exit 2, so the report in `reports/` exists whatever the gate says.
The script then exits with the same code. On gin this ends with `unisupply exited with 2`, the policy violations on
stderr and `reports/unisupply.json` written. Upload `reports/` as your CI system's build artifact.

The moderate preset includes `max_grade`, so a Pending scan fails the job with exit 2. A custom policy needs its own `max_grade`; see section 3.

A module with no dependencies writes no JSON: there is nothing to grade. The exit code is still the policy's.
