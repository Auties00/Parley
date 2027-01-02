#!/bin/bash
# Fetches the sources the SDP grammar checks read (harness/sdp/SdpAbnfSourceTest) into the directory given as the
# first argument, which the test jobs pass as -Dparley.harness.sources: every RFC text an ABNF module names in its
# ";@source rfcNNNN.txt sha256 <digest>" header, from rfc-editor.org, checked against that digest, and the RFC
# Editor's errata.json. An RFC text is immutable once published, so its digest pins it; errata.json grows with every
# erratum filed against any RFC and has no digest to pin, so the test reads from it only the status and text of the
# errata errata.abnf names.
set -euo pipefail

out=${1:?usage: fetch-rfc-sources.sh <directory>}
mkdir -p "$out"
modules=src/test/resources/com/github/auties00/parley/harness/sdp/abnf

# The file is read from standard input: sha256sum escapes a name holding a backslash (a Windows runner's
# RUNNER_TEMP) by prefixing the digest with one
if command -v sha256sum >/dev/null 2>&1; then
    digest() { sha256sum < "$1" | cut -d' ' -f1; }
else
    digest() { shasum -a 256 < "$1" | cut -d' ' -f1; }
fi

fetch() {
    local url=$1 file=$2 attempt
    for attempt in 1 2 3; do
        if curl -fsSL --retry 2 -o "$file" "$url"; then
            return 0
        fi
        sleep $((attempt * 5))
    done
    echo "could not fetch $url" >&2
    return 1
}

sed -n 's/^;@source \(rfc[0-9]*\.txt\) sha256 \([0-9a-f]\{64\}\)$/\1 \2/p' "$modules"/*.abnf | tr -d '\r' | sort -u |
    while read -r name expected; do
        fetch "https://www.rfc-editor.org/rfc/$name" "$out/$name"
        actual=$(digest "$out/$name")
        if [ "$actual" != "$expected" ]; then
            echo "$name has SHA-256 $actual, not the $expected its ABNF module was copied from" >&2
            exit 1
        fi
        echo "fetched $name ($actual)"
    done

fetch https://www.rfc-editor.org/errata.json "$out/errata.json"
echo "fetched errata.json ($(digest "$out/errata.json"))"
