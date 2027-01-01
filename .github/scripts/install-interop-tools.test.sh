#!/usr/bin/env bash
# Tests install-interop-tools.sh without the network or a compiler: an archive whose SHA-256 differs from its pin must
# stop the script before anything is unpacked or built, a command that fails inside fetch must stop it even without an
# explicit exit, an archive that matches its pin must be unpacked, built and recorded, a build must be reused only when
# its record names the pinned archive, a tool the pin file does not name must stop the script with a message naming the
# file, and the pin file the codecs job uses must pin FFmpeg and OpenH264 to a release, an https archive and a SHA-256
# each. The archives are local files fetched through file:// URLs, and make is a fake that records what it builds.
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

# fetch runs in a command substitution, where set -e holds only through inherit_errexit: a command that fails in
# fetch must stop the script even where fetch has no explicit exit. A copy with a failing command planted at the start
# of fetch must stop before the checksum check; the same copy without the shopt must reach it, which shows that the
# probe tells the two apart.
planted="$work/planted.sh"
sed 's/^  local tool="\$1" url sha archive$/&\n  false/' "$script" > "$planted"
grep -qx '  false' "$planted" || fail "the failure could not be planted at the start of fetch"
if PARLEY_INTEROP_TOOLS_PINS="$work/wrong.tsv" bash "$planted" "$work/out3" > "$work/planted.log" 2>&1; then
    fail "a command that failed inside fetch was ignored"
fi
if grep -q "does not have the SHA-256" "$work/planted.log"; then
    fail "fetch went on after a command in it failed: $(cat "$work/planted.log")"
fi
grep -v '^shopt -s inherit_errexit$' "$planted" > "$work/planted-without-shopt.sh"
PARLEY_INTEROP_TOOLS_PINS="$work/wrong.tsv" bash "$work/planted-without-shopt.sh" "$work/out4" \
    > "$work/planted-without-shopt.log" 2>&1 || true
grep -q "does not have the SHA-256" "$work/planted-without-shopt.log" \
    || fail "without inherit_errexit the planted failure should be ignored, so the probe proves nothing:"\
" $(cat "$work/planted-without-shopt.log")"

# A restored cache: an FFmpeg that reports the pinned release and records the pinned archive. OpenH264's archive is a
# tiny tarball whose SHA-256 is its pin, which the fake make builds into an h264dec that records nothing else.
mkdir -p "$work/cache/ffmpeg/bin" "$work/h264-source/openh264-2.6.0" "$work/good-archives"
printf '#!/bin/sh\necho "ffmpeg version 8.0.1 Copyright (c) the FFmpeg developers"\n' > "$work/cache/ffmpeg/bin/ffmpeg"
chmod +x "$work/cache/ffmpeg/bin/ffmpeg"
printf 'a source tree\n' > "$work/h264-source/openh264-2.6.0/README"
tar -czf "$work/good-archives/openh264-2.6.0.tar.gz" -C "$work/h264-source" openh264-2.6.0
cp "$work/good-archives/openh264-2.6.0.tar.gz" "$work/openh264-2.6.0.tar.gz.kept"
good="$(sha256sum "$work/good-archives/openh264-2.6.0.tar.gz" | cut -d' ' -f1)"
ffmpeg_sha="1111111111111111111111111111111111111111111111111111111111111111"
printf '# tool\tversion\tsource\tsha256\nffmpeg\t8.0.1\tfile:///nowhere/ffmpeg-8.0.1.tar.xz\t%s\nopenh264\t2.6.0\tfile://%s\t%s\n' \
    "$ffmpeg_sha" "$(url_path "$work/good-archives/openh264-2.6.0.tar.gz")" "$good" > "$work/good.tsv"
printf '%s\n' "$ffmpeg_sha" > "$work/cache/ffmpeg/.source-sha256"
cat > "$work/fake-make" <<'MAKE'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$FAKE_MAKE_LOG"
dir=.
while [ $# -gt 0 ]; do
    case "$1" in
        -C) dir="$2"; shift 2 ;;
        h264dec) printf '#!/bin/sh\n' > "$dir/h264dec"; chmod +x "$dir/h264dec"; shift ;;
        *) shift ;;
    esac
done
MAKE
chmod +x "$work/fake-make"
install_good() {
    PARLEY_INTEROP_TOOLS_PINS="$work/good.tsv" GITHUB_ENV="$work/good-env" MAKE="$work/fake-make" \
        FAKE_MAKE_LOG="$work/make.log" bash "$script" "$work/cache" > "$work/$1.log" 2>&1
}
built="$work/cache/openh264-2.6.0"

if ! install_good first; then
    fail "an archive that matches its pin was refused: $(cat "$work/first.log")"
fi
grep -q "FFmpeg 8.0.1 already built" "$work/first.log" \
    || fail "the cached FFmpeg that records the pinned archive was not reused: $(cat "$work/first.log")"
[ -x "$built/h264dec" ] || fail "h264dec was not built from the archive that matches its pin"
[ -f "$built/README" ] || fail "the archive was not unpacked into the build directory"
[ "$(cat "$built/.source-sha256" 2>/dev/null)" = "$good" ] \
    || fail "the build does not record the SHA-256 of the archive it came from"
[ "$(grep -c h264dec "$work/make.log" 2>/dev/null)" = 1 ] || fail "h264dec was not built exactly once"
[ ! -e "$work/cache/openh264-2.6.0.tar.gz" ] || fail "the archive was kept after it was unpacked"
grep -qx "PARLEY_TEST_H264DEC=$built/h264dec" "$work/good-env" || fail "h264dec was not announced: $(cat "$work/good-env")"

# The source archive is gone, so a rebuild would fail to fetch it: reusing the recorded build must not need it
rm -f "$work/good-archives/openh264-2.6.0.tar.gz"
if ! install_good reuse; then
    fail "a build that records the pinned archive was not reused: $(cat "$work/reuse.log")"
fi
grep -q "h264dec already built" "$work/reuse.log" || fail "the reuse is not reported: $(cat "$work/reuse.log")"
[ "$(grep -c h264dec "$work/make.log")" = 1 ] || fail "a build that records the pinned archive was built again"

# A build that records another archive is rebuilt from the pinned one
cp "$work/openh264-2.6.0.tar.gz.kept" "$work/good-archives/openh264-2.6.0.tar.gz"
printf '%s\n' "$wrong" > "$built/.source-sha256"
if ! install_good stale; then
    fail "a build that records another archive could not be rebuilt: $(cat "$work/stale.log")"
fi
grep -q "h264dec already built" "$work/stale.log" && fail "a build that records another archive was reused"
[ "$(grep -c h264dec "$work/make.log")" = 2 ] || fail "a build that records another archive was not built again"
[ "$(cat "$built/.source-sha256")" = "$good" ] || fail "the rebuild does not record the pinned archive"

# A build without a record is rebuilt too
cp "$work/openh264-2.6.0.tar.gz.kept" "$work/good-archives/openh264-2.6.0.tar.gz"
rm -f "$built/.source-sha256"
install_good unrecorded || fail "a build without a record could not be rebuilt: $(cat "$work/unrecorded.log")"
[ "$(grep -c h264dec "$work/make.log")" = 3 ] || fail "a build without a record was not built again"

# An FFmpeg that reports the pinned release but records another archive is rebuilt, here from an archive that is not
# there, so the script must stop instead of reusing it
printf '%s\n' "$wrong" > "$work/cache/ffmpeg/.source-sha256"
if install_good ffmpeg-stale; then
    fail "an FFmpeg that records another archive was reused"
fi
grep -q "FFmpeg 8.0.1 already built" "$work/ffmpeg-stale.log" \
    && fail "an FFmpeg that records another archive was reported as reused"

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
