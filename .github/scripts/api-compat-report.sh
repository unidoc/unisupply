#!/usr/bin/env bash
#
# Turn gorelease's output into a markdown report and a verdict, for the
# API Compatibility job.
#
# gorelease (golang.org/x/exp/cmd/gorelease), run without -version, exits 0
# whether or not it finds incompatible changes: it only suggests the next
# version. It exits non-zero when it could not compare at all (for example,
# the base version could not be downloaded). So the exit code alone cannot
# tell a clean API from a broken one; this script reads the report's
# "## incompatible changes" sections.
#
# gorelease's report is a list of packages, each a "# <import path>" header
# followed by "## incompatible changes" and/or "## compatible changes"
# sections, and ends with a "# summary" section.
#
# Usage:
#   api-compat-report.sh <gorelease-output> <gorelease-exit-code> <base-tag>
#
# Writes markdown to stdout. Exits:
#   0  no incompatible changes
#   1  incompatible changes found (listed per package)
#   2  usage error, or gorelease failed or wrote no report (nothing was
#      compared, which is never reported as clean)
#
# The report goes inside a "~~~~" fence: package paths and identifiers cannot
# contain a tilde, so no line of it can close the fence.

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

if [[ "$rc" -ne 0 ]] || ! grep -qx '# summary' "$out"; then
  echo "**gorelease did not compare the API** (exit code ${rc}). Nothing was checked; this is not a pass."
  full_report
  exit 2
fi

# The incompatible lines, prefixed by their package: "<package>\t<line>".
incompatible="$(awk '
  /^# / { pkg = substr($0, 3); section = ""; next }
  /^## / { section = substr($0, 4); next }
  section == "incompatible changes" && NF { printf "%s\t%s\n", pkg, $0 }
' "$out")"

if [[ -z "$incompatible" ]]; then
  echo "No incompatible changes to the exported API."
  full_report
  exit 0
fi

count="$(printf '%s\n' "$incompatible" | wc -l | tr -d ' ')"
echo "**${count} incompatible change(s)** to the exported API:"
printf '%s\n' "$incompatible" | awk -F '\t' '
  $1 != pkg { if (pkg != "") print "~~~~"; pkg = $1; printf "\n`%s`\n\n~~~~\n", pkg }
  { print $2 }
  END { if (pkg != "") print "~~~~" }
'
full_report
exit 1
