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
