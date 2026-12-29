#!/usr/bin/env bash
# Tests install-interop-tools.sh without the network or a compiler: an archive whose SHA-256 differs from its pin must
# stop the script before anything is unpacked or built, a tool the pin file does not name must stop it with a message
# naming the file, and the pin file the codecs job uses must pin FFmpeg and OpenH264 to a release, an https archive and
# a SHA-256 each. The archives are local files fetched through file:// URLs.
#
# Usage: .github/scripts/install-interop-tools.test.sh
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
script="$here/install-interop-tools.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0

fail() {
    echo "FAIL: $1"
    failures=$((failures + 1))
}

# A file:// URL needs the path the curl on the PATH reads: a Windows one under Git Bash or MSYS
url_path() {
    if command -v cygpath > /dev/null; then cygpath -m "$1"; else printf '%s\n' "$1"; fi
}

mkdir -p "$work/archives"
printf 'not FFmpeg\n' > "$work/archives/ffmpeg-8.0.1.tar.xz"
wrong="0000000000000000000000000000000000000000000000000000000000000000"
printf '# tool\tversion\tsource\tsha256\nffmpeg\t8.0.1\tfile://%s\t%s\nopenh264\t2.6.0\tfile://%s\t%s\n' \
    "$(url_path "$work/archives/ffmpeg-8.0.1.tar.xz")" "$wrong" "$(url_path "$work/archives/openh264.tar.gz")" \
    "$wrong" > "$work/wrong.tsv"
if PARLEY_INTEROP_TOOLS_PINS="$work/wrong.tsv" GITHUB_ENV="$work/env" bash "$script" "$work/out" \
    > "$work/wrong.log" 2>&1; then
    fail "an archive with another SHA-256 than its pin was accepted"
fi
grep -q "does not have the SHA-256" "$work/wrong.log" \
    || fail "the checksum mismatch is not reported: $(cat "$work/wrong.log")"
[ ! -e "$work/out/ffmpeg-8.0.1.tar.xz" ] || fail "the archive that failed its checksum was kept"
[ ! -e "$work/out/ffmpeg-src" ] || fail "the archive was unpacked before its checksum was checked"
[ ! -s "$work/env" ] || fail "the programs were announced although none was built"

printf '# tool\tversion\tsource\tsha256\nopenh264\t2.6.0\tfile:///nowhere\t%s\n' "$wrong" > "$work/no-ffmpeg.tsv"
if PARLEY_INTEROP_TOOLS_PINS="$work/no-ffmpeg.tsv" bash "$script" "$work/out2" > "$work/missing.log" 2>&1; then
    fail "a pin file without FFmpeg was accepted"
fi
grep -q "pins no source archive for ffmpeg" "$work/missing.log" \
    || fail "the missing pin is not named: $(cat "$work/missing.log")"

pins="$here/../interop-tools.tsv"
for tool in ffmpeg openh264; do
    row="$(awk -F'\t' -v tool="$tool" '!/^#/ && $1 == tool' "$pins")"
    [ -n "$row" ] || { fail "$pins pins no $tool"; continue; }
    version="$(printf '%s\n' "$row" | cut -f2)"
    source="$(printf '%s\n' "$row" | cut -f3)"
    sha="$(printf '%s\n' "$row" | cut -f4)"
    [[ "$version" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] || fail "$tool is pinned to '$version', not a release"
    [[ "$source" == https://* && "$source" == *"$version"* ]] \
        || fail "$tool's archive '$source' is not an https URL naming release $version"
    [[ "$sha" =~ ^[0-9a-f]{64}$ ]] || fail "$tool's checksum '$sha' is not a SHA-256"
done

if [ "$failures" -gt 0 ]; then
    echo "$failures failure(s)"
    exit 1
fi
echo "install-interop-tools.sh: all checks passed"
