#!/usr/bin/env bash
# Fetches every document of .github/literal-sources.tsv into a directory, for LiteralTableTest's quote checks
# (-Dparley.harness.sources), and fails unless each holds the SHA-256 the table names, so a quote is never checked
# against another version of its source, or against an error page.
#
# Usage: fetch-literal-sources.sh <directory>
set -euo pipefail
DIRECTORY="$1"
TABLE="$(dirname "$0")/../literal-sources.tsv"
mkdir -p "$DIRECTORY"
failures=0
while IFS=$'\t' read -r name url sha256; do
  case "$name" in ''|'#'*) continue ;; esac
  if ! curl -fsSL --retry 4 --retry-delay 5 --retry-all-errors -o "$DIRECTORY/$name" "$url"; then
    echo "::error title=Literal sources::$name could not be fetched from $url"
    failures=$((failures + 1))
    continue
  fi
  # read from standard input: sha256sum escapes a name holding a backslash (a Windows runner's RUNNER_TEMP) by
  # putting a backslash before the digest
  actual="$( (sha256sum < "$DIRECTORY/$name" 2>/dev/null || shasum -a 256 < "$DIRECTORY/$name") | cut -d' ' -f1)"
  if [ "$actual" != "$sha256" ]; then
    echo "::error title=Literal sources::$name from $url has SHA-256 $actual, the table names $sha256"
    failures=$((failures + 1))
  fi
done < "$TABLE"
if [ "$failures" -gt 0 ]; then
  echo "$failures source document(s) missing or changed" >&2
  exit 1
fi
echo "fetched $(grep -cv '^#' "$TABLE") source documents into $DIRECTORY"
