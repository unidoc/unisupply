#!/usr/bin/env bash
#
# Turn gorelease's output into a markdown report and a verdict, for the
# API Compatibility job.
#
# gorelease (golang.org/x/exp/cmd/gorelease), run with -base and without
# -version, writes a report and suggests the next version. Its exit code does
# not give the verdict this job needs:
#   - against a v0 base it exits 0 whether or not it finds incompatible
#     changes;
#   - against a v1 or later base, incompatible changes make it exit 1 with a
#     complete report ("Cannot suggest a release version." / "Incompatible
#     changes were detected.");
#   - it also exits 1, with a complete comparison, when it prints a
#     "# diagnostics" section (for example a retracted requirement or missing
#     go.sum sums), and when it could not load some packages;
#   - it exits 1, with a complete comparison, when the base is not the newest
#     version the module proxy lists for its major version ("Can only suggest
#     a release version when compared against the most recent version of this
#     major"): just after a release, before the proxy's list includes the new
#     tag, or when a newer pre-release is tagged. That message is only about
#     the suggested version, so it does not change the verdict;
#   - it exits non-zero without a report when it could not compare at all
#     (for example, the base version could not be downloaded).
# So this script reads the report first and uses the exit code last.
#
# gorelease's report is a list of packages, each a "# <import path>" header
# followed by "## errors in base version:", "## errors in release version:",
# "## incompatible changes" and/or "## compatible changes" sections, then an
# optional "# diagnostics" section, and ends with a "# summary" section.
#
# Usage:
#   api-compat-report.sh <gorelease-output> <gorelease-exit-code> <base-tag>
#
# Writes markdown to stdout. Exits:
#   0  no incompatible changes
#   1  incompatible changes found (listed per package), and nothing else
#      wrong
#   2  usage error; gorelease wrote no report (nothing was compared, which is
#      never reported as clean); or the report is not usable as it stands:
#      some packages could not be loaded, gorelease printed diagnostics, or
#      it exited non-zero for a reason other than incompatible changes or a
#      base that is not the newest version. The incompatible changes it did
#      find are still listed.
#
# The report goes inside a "~~~~" fence. gorelease's messages can contain
# tildes (type sets such as interface{~int}), but a fence is closed only by a
# line made entirely of tildes, at least four, and gorelease never prints one.

set -euo pipefail

if [[ $# -ne 3 ]]; then
  echo "usage: $0 <gorelease-output> <gorelease-exit-code> <base-tag>" >&2
  exit 2
fi
out="$1"
rc="$2"
base="$3"

if [[ ! -f "$out" ]]; then
  echo "ERROR: $out does not exist" >&2
  exit 2
fi
if [[ ! "$rc" =~ ^[0-9]+$ ]]; then
  echo "ERROR: gorelease exit code '$rc' is not a number" >&2
  exit 2
fi

echo "## API compatibility against \`${base}\`"
echo

full_report() {
  echo
  echo "<details><summary>Full gorelease output</summary>"
  echo
  echo "~~~~"
  cat "$out"
  echo "~~~~"
  echo
  echo "</details>"
}

if ! grep -qx '# summary' "$out"; then
  echo "**gorelease did not compare the API** (exit code ${rc}). Nothing was checked; this is not a pass."
  full_report
  exit 2
fi

echo "Changes since \`${base}\`, including those already merged, not only this pull request's."
echo

# The incompatible lines, prefixed by their package: "<package>\t<line>".
incompatible="$(awk '
  /^# / { pkg = substr($0, 3); section = ""; next }
  /^## / { section = substr($0, 4); next }
  section == "incompatible changes" && NF { printf "%s\t%s\n", pkg, $0 }
' "$out")"

# The lines of the "# summary" section.
summary="$(awk '
  /^# / { in_summary = ($0 == "# summary"); next }
  in_summary { print }
' "$out")"

# Set when gorelease did not suggest a version only because the base is not
# the newest version the module proxy lists for its major version (older
# when the proxy's list lags a new tag, newer when a pre-release is tagged).
# The comparison is complete; the line names that newest version. gorelease
# prints one reason under "Cannot suggest a release version.", so its other
# reasons (a different module path, errors, a dependency on a higher version
# of itself) still make a non-zero exit a problem.
not_newest="$(grep -m 1 '^Can only suggest a release version when compared against the most recent version of this major: ' <<<"$summary" || true)"

# Why the report is not usable as it stands, if it is not.
problem=""
if grep -qxE '## errors in (base|release) version:' "$out"; then
  problem="gorelease could not load some packages, so the comparison is incomplete: see the \"## errors in\" sections below."
elif grep -qx '# diagnostics' "$out"; then
  problem="gorelease compared the API but reported problems with the module: see \"# diagnostics\" below."
elif [[ "$rc" -ne 0 ]] && [[ -z "$not_newest" ]] \
  && ! { [[ -n "$incompatible" ]] && grep -qx 'Incompatible changes were detected.' <<<"$summary"; }; then
  problem="gorelease compared the API but exited with code ${rc}: see \"# summary\" below."
fi

if [[ -z "$problem" && -n "$not_newest" ]]; then
  newest="${not_newest##*: }"
  newest="${newest%.}"
  echo "gorelease suggested no version, because the newest version the module proxy lists for this major version is \`${newest}\`, not \`${base}\`. The comparison against \`${base}\` is complete."
  echo
fi

list_incompatible() {
  local count
  count="$(printf '%s\n' "$incompatible" | wc -l | tr -d ' ')"
  echo "**${count} incompatible change(s)** to the exported API:"
  printf '%s\n' "$incompatible" | awk -F '\t' '
    $1 != pkg { if (pkg != "") print "~~~~"; pkg = $1; printf "\n`%s`\n\n~~~~\n", pkg }
    { print $2 }
    END { if (pkg != "") print "~~~~" }
  '
}

if [[ -n "$problem" ]]; then
  echo "**The API comparison is not usable as it stands** (exit code ${rc}). ${problem}"
  if [[ -n "$incompatible" ]]; then
    echo
    list_incompatible
  fi
  full_report
  exit 2
fi

if [[ -z "$incompatible" ]]; then
  echo "No incompatible changes to the exported API."
  full_report
  exit 0
fi

list_incompatible
full_report
exit 1
