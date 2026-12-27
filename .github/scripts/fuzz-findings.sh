#!/usr/bin/env bash
# Names, on the page of a CI run, the findings of the latest finished fuzzing run of main (fuzz.yml) whose inputs this
# commit does not replay. They are warnings: a finding may be fixed already by a commit no fuzzing run has seen. A run
# that failed without a finding fuzzed nothing, or not everything, and is named too.
#
# Usage: fuzz-findings.sh <directory>
# Needs GH_TOKEN with actions: read.
set -uo pipefail
DIRECTORY="$1"
mkdir -p "$DIRECTORY"

run=$(gh run list -R "$GITHUB_REPOSITORY" --workflow fuzz.yml --branch main --status completed --limit 10 \
  --json databaseId,conclusion,headSha,createdAt,url \
  --jq '[.[] | select(.conclusion == "success" or .conclusion == "failure")][0]
        | select(. != null) | "\(.databaseId) \(.conclusion) \(.headSha[0:9]) \(.createdAt[0:10]) \(.url)"' | tr -d '\r')
if [ -z "$run" ]; then
  echo "::warning title=Fuzzing::no finished fuzzing run of main found"
  exit 0
fi
read -r id conclusion commit date url <<< "$run"
echo "fuzzing run $url ($conclusion, $date, $commit)"
if gh run download "$id" -R "$GITHUB_REPOSITORY" --pattern 'fuzz-shard-*' --dir "$DIRECTORY"; then
  python3 tools/fuzz/fuzz.py summary "$DIRECTORY" --unsaved --level warning \
    --title "Findings of the fuzzing run of $date ($commit) that no test replays"
fi
if [ "$conclusion" = failure ]; then
  echo "::warning title=Fuzzing::the fuzzing run of $date ($commit) failed: $url"
fi
