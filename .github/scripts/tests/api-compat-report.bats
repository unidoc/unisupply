#!/usr/bin/env bats
# Tests for .github/scripts/api-compat-report.sh
#
# The fixtures are gorelease output as golang.org/x/exp/cmd/gorelease
# v0.0.0-20261211212107-2c960c75c82f writes it, run with -base and no -version:
#   - compatible: this repository at 3cf58b5 against v0.10.0 (exit 0);
#   - one incompatible change: the same tree with scanner.TakeoverCandidates
#     unexported (exit 0, although the change is incompatible);
#   - a failed run: an unknown base version (exit 1);
#   - two packages with incompatible changes, shaped like the v0.8.0 to v0.9.0
#     report (incompatible and compatible sections mixed).
# The cases for a v1 base, diagnostics, load errors, a base that is not the
# newest version and a non-zero exit not explained by either take their
# reports from gorelease's own testdata at the same version
# (basic/v1_incompatible_suggest, tidy/no_sum, fix/incompatible_other_suggest,
# alreadyexists/alreadyexists_suggest_minor, cycle/cycle_suggest_error);
# gorelease exits 1 for each. "diagnostics with incompatible changes", "base
# not the newest version, with incompatible changes" and "non-zero exit not
# explained by incompatible changes" combine sections from those reports.
# "base not the newest version, older in the proxy's list" is hand-written:
# alreadyexists_suggest_minor's summary with the versions of the case where
# the proxy's list does not include a new tag yet.

SCRIPT="$(cd "$(dirname "$BATS_TEST_FILENAME")/.." && pwd)/api-compat-report.sh"

bats_require_minimum_version 1.5.0

setup() {
  OUT="$BATS_TEST_TMPDIR/gorelease.txt"
}

@test "compatible: exit 0 and says no incompatible changes" {
  cat > "$OUT" <<'EOF'
# summary
Suggested version: v0.11.0
EOF
  run --separate-stderr bash "$SCRIPT" "$OUT" 0 v0.10.0
  [ "$status" -eq 0 ]
  [[ "$output" == *'## API compatibility against `v0.10.0`'* ]]
  [[ "$output" == *"No incompatible changes to the exported API."* ]]
  [[ "$output" == *"Suggested version: v0.11.0"* ]]
}

@test "one incompatible change: exit 1 even though gorelease exited 0" {
  cat > "$OUT" <<'EOF'
# github.com/unidoc/unisupply/pkg/scanner
## incompatible changes
TakeoverCandidates: removed

# summary
Suggested version: v0.11.0
EOF
  run --separate-stderr bash "$SCRIPT" "$OUT" 0 v0.10.0
  [ "$status" -eq 1 ]
  [[ "$output" == *"**1 incompatible change(s)** to the exported API:"* ]]
  [[ "$output" == *'`github.com/unidoc/unisupply/pkg/scanner`'* ]]
  [[ "$output" == *"TakeoverCandidates: removed"* ]]
}

@test "several packages: only incompatible lines are listed, each under its package" {
  cat > "$OUT" <<'EOF'
# github.com/unidoc/unisupply/pkg/grade
## compatible changes
Checks.VulnScanCode: added

# github.com/unidoc/unisupply/pkg/runner
## incompatible changes
Options: old is comparable, new is not
## compatible changes
Options.CalledPass: added

# github.com/unidoc/unisupply/pkg/scanner
## incompatible changes
VulnScanOptions: old is comparable, new is not

# summary
Suggested version: v0.9.0
EOF
  run --separate-stderr bash "$SCRIPT" "$OUT" 0 v0.8.0
  [ "$status" -eq 1 ]
  [[ "$output" == *"**2 incompatible change(s)**"* ]]
  # The listing (before the full output) names runner and scanner, not grade.
  listing="${output%%<details>*}"
  [[ "$listing" == *'`github.com/unidoc/unisupply/pkg/runner`'* ]]
  [[ "$listing" == *"Options: old is comparable, new is not"* ]]
  [[ "$listing" == *'`github.com/unidoc/unisupply/pkg/scanner`'* ]]
  [[ "$listing" == *"VulnScanOptions: old is comparable, new is not"* ]]
  [[ "$listing" != *"pkg/grade"* ]]
  [[ "$listing" != *"Options.CalledPass: added"* ]]
  [[ "$listing" != *"Checks.VulnScanCode"* ]]
}

@test "the heading says the list covers every change since the base" {
  cat > "$OUT" <<'EOF'
# summary
Suggested version: v0.11.0
EOF
  run --separate-stderr bash "$SCRIPT" "$OUT" 0 v0.10.0
  [ "$status" -eq 0 ]
  [[ "$output" == *'Changes since `v0.10.0`, including those already merged, not only this pull request'"'"'s.'* ]]
}

@test "v1 base: incompatible changes with exit 1 are listed, exit 1" {
  cat > "$OUT" <<'EOF'
# example.com/basic/a
## incompatible changes
A2: removed

# example.com/basic/b
## incompatible changes
package removed

# summary
Cannot suggest a release version.
Incompatible changes were detected.
EOF
  run --separate-stderr bash "$SCRIPT" "$OUT" 1 v1.1.1
  [ "$status" -eq 1 ]
  [[ "$output" == *"**2 incompatible change(s)** to the exported API:"* ]]
  listing="${output%%<details>*}"
  [[ "$listing" == *'`example.com/basic/a`'* ]]
  [[ "$listing" == *"A2: removed"* ]]
  [[ "$listing" == *'`example.com/basic/b`'* ]]
  [[ "$listing" == *"package removed"* ]]
  [[ "$output" != *"did not compare"* ]]
  [[ "$output" != *"not usable"* ]]
}

@test "diagnostics: exit 2, says the comparison ran" {
  cat > "$OUT" <<'EOF'
# diagnostics
go.sum: one or more sums are missing. Run 'go mod tidy' to add missing sums.

# summary
Suggested version: v0.1.0
EOF
  run --separate-stderr bash "$SCRIPT" "$OUT" 1 v0.0.1
  [ "$status" -eq 2 ]
  [[ "$output" == *"gorelease compared the API but reported problems with the module"* ]]
  [[ "$output" == *"one or more sums are missing"* ]]
  [[ "$output" != *"Nothing was checked"* ]]
  [[ "$output" != *"incompatible change(s)"* ]]
}

@test "diagnostics with incompatible changes: exit 2, the changes are still listed" {
  cat > "$OUT" <<'EOF'
# github.com/unidoc/unisupply/pkg/scanner
## incompatible changes
TakeoverCandidates: removed

# diagnostics
go.sum: one or more sums are missing. Run 'go mod tidy' to add missing sums.

# summary
Suggested version: v0.11.0
EOF
  run --separate-stderr bash "$SCRIPT" "$OUT" 1 v0.10.0
  [ "$status" -eq 2 ]
  [[ "$output" == *"reported problems with the module"* ]]
  listing="${output%%<details>*}"
  [[ "$listing" == *"**1 incompatible change(s)**"* ]]
  [[ "$listing" == *"TakeoverCandidates: removed"* ]]
}

@test "packages that could not be loaded: exit 2 even with incompatible changes" {
  cat > "$OUT" <<'EOF'
# example.com/fix/bad
## errors in base version:
bad/bad.go:3:15: undefined: NOTYPE

## incompatible changes
Broken: changed from func() invalid type to func() int

# example.com/fix/good
## incompatible changes
Good: changed from func() int to func() string

# summary
Cannot suggest a release version.
Errors were found.
EOF
  run --separate-stderr bash "$SCRIPT" "$OUT" 1 v1.0.0
  [ "$status" -eq 2 ]
  [[ "$output" == *"could not load some packages, so the comparison is incomplete"* ]]
  listing="${output%%<details>*}"
  [[ "$listing" == *"**2 incompatible change(s)**"* ]]
  [[ "$listing" == *"Good: changed from func() int to func() string"* ]]
  [[ "$output" != *"Nothing was checked"* ]]
}

@test "base not the newest version: exit 0, the comparison is complete" {
  cat > "$OUT" <<'EOF'
# example.com/basic/a
## compatible changes
B: added

# summary
Cannot suggest a release version.
Can only suggest a release version when compared against the most recent version of this major: v0.1.2.
EOF
  run --separate-stderr bash "$SCRIPT" "$OUT" 1 v0.0.1
  [ "$status" -eq 0 ]
  [[ "$output" == *'newest version the module proxy lists for this major version is `v0.1.2`, not `v0.0.1`'* ]]
  [[ "$output" == *"No incompatible changes to the exported API."* ]]
  [[ "$output" != *"not usable"* ]]
}

@test "base not the newest version, with incompatible changes: exit 1, changes listed" {
  cat > "$OUT" <<'EOF'
# example.com/basic/a
## incompatible changes
A2: removed

# summary
Cannot suggest a release version.
Can only suggest a release version when compared against the most recent version of this major: v0.1.2.
EOF
  run --separate-stderr bash "$SCRIPT" "$OUT" 1 v0.0.1
  [ "$status" -eq 1 ]
  [[ "$output" == *"**1 incompatible change(s)** to the exported API:"* ]]
  [[ "${output%%<details>*}" == *"A2: removed"* ]]
  [[ "$output" != *"not usable"* ]]
}

@test "base not the newest version, older in the proxy's list: names it, exit 0" {
  cat > "$OUT" <<'EOF'
# summary
Cannot suggest a release version.
Can only suggest a release version when compared against the most recent version of this major: v0.10.0.
EOF
  run --separate-stderr bash "$SCRIPT" "$OUT" 1 v0.11.0
  [ "$status" -eq 0 ]
  [[ "$output" == *'is `v0.10.0`, not `v0.11.0`'* ]]
}

@test "non-zero exit with a summary and no incompatible changes: exit 2, names the exit code" {
  cat > "$OUT" <<'EOF'
# summary
Cannot suggest a release version.
Module indirectly depends on a higher version of itself (v1.5.0) than the base version (v1.0.0).
EOF
  run --separate-stderr bash "$SCRIPT" "$OUT" 1 v1.0.0
  [ "$status" -eq 2 ]
  [[ "$output" == *"gorelease compared the API but exited with code 1"* ]]
  [[ "$output" == *"indirectly depends on a higher version of itself"* ]]
  [[ "$output" != *"Nothing was checked"* ]]
}

@test "non-zero exit not explained by incompatible changes: exit 2, changes still listed" {
  cat > "$OUT" <<'EOF'
# example.com/basic/a
## incompatible changes
A2: removed

# summary
Cannot suggest a release version.
Module indirectly depends on a higher version of itself (v1.5.0) than the base version (v1.0.0).
EOF
  run --separate-stderr bash "$SCRIPT" "$OUT" 1 v1.0.0
  [ "$status" -eq 2 ]
  [[ "$output" == *"exited with code 1"* ]]
  [[ "${output%%<details>*}" == *"A2: removed"* ]]
}

@test "gorelease failed: exit 2, never reported as clean" {
  cat > "$OUT" <<'EOF'
gorelease: error downloading module github.com/unidoc/unisupply@v0.99.99: github.com/unidoc/unisupply@v0.99.99: invalid version: unknown revision v0.99.99
EOF
  run --separate-stderr bash "$SCRIPT" "$OUT" 1 v0.99.99
  [ "$status" -eq 2 ]
  [[ "$output" == *"**gorelease did not compare the API** (exit code 1)"* ]]
  [[ "$output" == *"unknown revision v0.99.99"* ]]
  [[ "$output" != *"No incompatible changes"* ]]
}

@test "exit 0 without a summary section: exit 2" {
  printf 'something unexpected\n' > "$OUT"
  run --separate-stderr bash "$SCRIPT" "$OUT" 0 v0.10.0
  [ "$status" -eq 2 ]
  [[ "$output" == *"did not compare the API"* ]]
}

@test "empty output with exit 0: exit 2" {
  : > "$OUT"
  run --separate-stderr bash "$SCRIPT" "$OUT" 0 v0.10.0
  [ "$status" -eq 2 ]
}

@test "the full output is fenced with tildes" {
  cat > "$OUT" <<'EOF'
# summary
Suggested version: v0.11.0
EOF
  run --separate-stderr bash "$SCRIPT" "$OUT" 0 v0.10.0
  [ "$status" -eq 0 ]
  [[ "$output" == *"<details><summary>Full gorelease output</summary>"* ]]
  [ "$(grep -c '^~~~~$' <<<"$output")" -eq 2 ]
}

@test "usage: wrong argument count exits 2" {
  run --separate-stderr bash "$SCRIPT" "$OUT" 0
  [ "$status" -eq 2 ]
  [[ "$stderr" == *"usage:"* ]]
}

@test "missing output file exits 2" {
  run --separate-stderr bash "$SCRIPT" "$BATS_TEST_TMPDIR/nope.txt" 0 v0.10.0
  [ "$status" -eq 2 ]
  [[ "$stderr" == *"does not exist"* ]]
}

@test "non-numeric exit code exits 2" {
  printf '# summary\n' > "$OUT"
  run --separate-stderr bash "$SCRIPT" "$OUT" abc v0.10.0
  [ "$status" -eq 2 ]
  [[ "$stderr" == *"is not a number"* ]]
}
