#!/usr/bin/env bash
# Builds the programs the codec interop tests check Parley against, at the releases .github/interop-tools.tsv pins:
# FFmpeg with the encoders and decoders the tests name (libx264, libvpx, libaom, dav1d, SVT-AV1, Opus, linked to the
# runner's own libraries), and OpenH264's decoder console h264dec. Each source archive is checked against its SHA-256
# before it is unpacked, and each build records that SHA-256 in a .source-sha256 file beside it. A build already in the
# directory (a cache the job restored) is kept only when its .source-sha256 names the pinned archive, and FFmpeg's also
# when it reports the pinned release; any other is rebuilt. The paths go to GITHUB_ENV when it is set, so the next
# steps' tests find the programs. The archives are deleted once unpacked. PARLEY_INTEROP_TOOLS_PINS names another pin
# file and MAKE another make, for install-interop-tools.test.sh.
#
# usage: install-interop-tools.sh <directory>
set -euo pipefail
# fetch runs in a command substitution, which keeps set -e only with this
shopt -s inherit_errexit

root="$(cd "$(dirname "$0")/../.." && pwd)"
pins="${PARLEY_INTEROP_TOOLS_PINS:-$root/.github/interop-tools.tsv}"
dest="${1:?usage: install-interop-tools.sh <directory>}"
mkdir -p "$dest"
dest="$(cd "$dest" && pwd)"

# The column of a tool's row: 2 the release, 3 the source archive, 4 its SHA-256
pin() {
  awk -F'\t' -v tool="$1" -v column="$2" '!/^#/ && $1 == tool { print $column }' "$pins"
}

# Downloads a tool's archive into the directory, checks it and prints its path
fetch() {
  local tool="$1" url sha archive
  url="$(pin "$tool" 3)"
  sha="$(pin "$tool" 4)"
  if [ -z "$url" ] || [ -z "$sha" ]; then
    echo "$pins pins no source archive for $tool" >&2
    exit 1
  fi
  archive="$dest/$(basename "$url")"
  if [ ! -f "$archive" ]; then
    curl -fsSL --retry 3 -o "$archive" "$url" || exit 1
  fi
  if ! echo "$sha  $archive" | sha256sum -c - >&2; then
    echo "$archive does not have the SHA-256 $pins pins" >&2
    rm -f "$archive"
    exit 1
  fi
  printf '%s\n' "$archive"
}

# Whether the first line of `ffmpeg -version` names exactly a release, as the tests' ExternalTool.isRelease reads it
is_release() {
  case "$1" in
    "ffmpeg version $2" | "ffmpeg version $2 "*) return 0 ;;
    *) return 1 ;;
  esac
}

# Whether a build directory records, in its .source-sha256, that it was built from the archive a tool's pin names
built_from_pin() {
  [ -f "$1/.source-sha256" ] && [ "$(cat "$1/.source-sha256")" = "$(pin "$2" 4)" ]
}

jobs="$(nproc 2>/dev/null || echo 2)"
make="${MAKE:-make}"

ffmpeg_release="$(pin ffmpeg 2)"
ffmpeg="$dest/ffmpeg/bin/ffmpeg"
if [ -x "$ffmpeg" ] && built_from_pin "$dest/ffmpeg" ffmpeg \
    && is_release "$("$ffmpeg" -hide_banner -version | head -1)" "$ffmpeg_release"; then
  echo "FFmpeg $ffmpeg_release already built in $dest/ffmpeg"
else
  archive="$(fetch ffmpeg)"
  rm -rf "$dest/ffmpeg-src" "$dest/ffmpeg"
  mkdir -p "$dest/ffmpeg-src"
  tar -xJf "$archive" -C "$dest/ffmpeg-src" --strip-components 1
  rm -f "$archive"
  (
    cd "$dest/ffmpeg-src"
    ./configure --prefix="$dest/ffmpeg" --enable-gpl --enable-version3 --enable-libx264 --enable-libvpx \
      --enable-libaom --enable-libdav1d --enable-libsvtav1 --enable-libopus --disable-doc --disable-debug \
      --disable-ffplay --disable-ffprobe
    "$make" -j"$jobs"
    "$make" install
  )
  rm -rf "$dest/ffmpeg-src"
  pin ffmpeg 4 > "$dest/ffmpeg/.source-sha256"
fi
version="$("$ffmpeg" -hide_banner -version | head -1)"
echo "$version"
if ! is_release "$version" "$ffmpeg_release"; then
  echo "the built FFmpeg is not release $ffmpeg_release" >&2
  exit 1
fi

openh264_release="$(pin openh264 2)"
h264dec="$dest/openh264-$openh264_release/h264dec"
if [ -x "$h264dec" ] && built_from_pin "$dest/openh264-$openh264_release" openh264; then
  echo "OpenH264 $openh264_release's h264dec already built in $dest"
else
  archive="$(fetch openh264)"
  rm -rf "$dest/openh264-$openh264_release"
  mkdir -p "$dest/openh264-$openh264_release"
  tar -xzf "$archive" -C "$dest/openh264-$openh264_release" --strip-components 1
  rm -f "$archive"
  "$make" -C "$dest/openh264-$openh264_release" -j"$jobs" h264dec
  pin openh264 4 > "$dest/openh264-$openh264_release/.source-sha256"
fi

if [ -n "${GITHUB_ENV:-}" ]; then
  echo "PARLEY_TEST_FFMPEG=$ffmpeg" >> "$GITHUB_ENV"
  echo "PARLEY_TEST_H264DEC=$h264dec" >> "$GITHUB_ENV"
fi
