#!/usr/bin/env bash
# Installs a black-box oracle tool at the version tools/testdata/oracles.tsv pins for the runner's platform, by the
# row's method, and checks that the installed tool reports the pinned version.
#
#   usage: install-oracle.sh <package>        for example: install-oracle.sh tshark
#
# apt rows are installed with apt-get at the row's package version, which apt checks against the signed archive;
# installer, dmg and source rows are downloaded from the row's source and checked against its sha256 before anything
# runs. A source row builds the release's command-line tools under $ORACLE_CACHE (default ~/.cache/parley-oracles,
# which CI caches) and links the program at the row's path; a build already there is linked without a download.
set -euo pipefail

package=${1:?usage: install-oracle.sh <package>}
root=$(cd "$(dirname "$0")/../.." && pwd)
table="$root/tools/testdata/oracles.tsv"

case "${RUNNER_OS:-$(uname -s)}" in
  Windows|MINGW*|MSYS*|CYGWIN*) platform=windows ;;
  macOS|Darwin) platform=macos ;;
  *) platform=linux ;;
esac

row=$(awk -F '\t' -v platform="$platform" -v package="$package" \
  '!/^#/ && NF > 0 && $1 == platform && $2 == package { print; exit }' "$table")
if [ -z "$row" ]; then
  echo "install-oracle: $table pins no $package for $platform" >&2
  exit 1
fi
IFS=$'\t' read -r _ _ version method source sha256 path _ <<< "$row"
work=${RUNNER_TEMP:-$(mktemp -d)}

# Downloads the row's source and fails unless its SHA-256 is the pinned one.
fetch() {
  local file=$1
  curl -fsSL --retry 3 -o "$file" "$source"
  local actual
  # read from standard input: sha256sum escapes a name holding a backslash (a Windows runner's RUNNER_TEMP) by
  # prefixing the digest with one
  if command -v sha256sum > /dev/null; then
    actual=$(sha256sum < "$file" | cut -d ' ' -f 1)
  else
    actual=$(shasum -a 256 < "$file" | cut -d ' ' -f 1)
  fi
  if [ "$actual" != "$sha256" ]; then
    echo "install-oracle: $source has SHA-256 $actual, not the pinned $sha256" >&2
    exit 1
  fi
}

case "$method" in
  apt)
    sudo apt-get update
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${source%% *}"
    ;;
  installer)
    fetch "$work/$package-installer.exe"
    # the NSIS installer's silent switch; PowerShell starts it so that the shell does not rewrite /S as a path
    powershell -NoProfile -Command "Start-Process -FilePath '$(cygpath -w "$work/$package-installer.exe")' -ArgumentList '/S' -Wait"
    ;;
  source)
    prefix="${ORACLE_CACHE:-$HOME/.cache/parley-oracles}/$package-$version"
    if [ ! -x "$prefix/bin/$package" ]; then
      fetch "$work/$package.tar.xz"
      sudo apt-get update
      # what a build of the command-line tools without the GUI needs (Wireshark's README.linux, 4.2 branch)
      sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends cmake ninja-build flex bison \
        libglib2.0-dev libgcrypt20-dev libc-ares-dev libpcre2-dev zlib1g-dev libpcap-dev
      tar -xJf "$work/$package.tar.xz" -C "$work"
      sourcedir=$(find "$work" -maxdepth 1 -type d -name "wireshark-$version" -print -quit)
      cmake -S "$sourcedir" -B "$work/$package-build" -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo \
        -DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_INSTALL_LIBDIR=lib -DCMAKE_INSTALL_RPATH="$prefix/lib" \
        -DBUILD_wireshark=OFF -DBUILD_logray=OFF -DENABLE_LUA=OFF \
        -DENABLE_PLUGINS=OFF -DBUILD_sharkd=OFF -DBUILD_rawshark=OFF -DBUILD_dumpcap=OFF -DBUILD_text2pcap=OFF \
        -DBUILD_mergecap=OFF -DBUILD_reordercap=OFF -DBUILD_editcap=OFF -DBUILD_capinfos=OFF -DBUILD_captype=OFF \
        -DBUILD_randpkt=OFF -DBUILD_dftest=OFF -DBUILD_fuzzshark=OFF -DBUILD_mmdbresolve=OFF \
        -DBUILD_androiddump=OFF -DBUILD_sshdump=OFF -DBUILD_ciscodump=OFF -DBUILD_udpdump=OFF \
        -DBUILD_randpktdump=OFF -DBUILD_wifidump=OFF -DBUILD_sdjournal=OFF -DBUILD_dpauxmon=OFF \
        -DBUILD_falcodump=OFF -DBUILD_etwdump=OFF
      cmake --build "$work/$package-build"
      cmake --install "$work/$package-build"
    fi
    sudo mkdir -p "$(dirname "$path")"
    sudo ln -sf "$prefix/bin/$package" "$path"
    ;;
  dmg)
    fetch "$work/$package.dmg"
    mount="$work/$package-volume"
    mkdir -p "$mount"
    hdiutil attach -nobrowse -readonly -mountpoint "$mount" "$work/$package.dmg"
    app=$(find "$mount" -maxdepth 1 -name '*.app' -print -quit)
    sudo cp -R "$app" /Applications/
    hdiutil detach "$mount"
    ;;
  *)
    echo "install-oracle: unknown method $method in $table" >&2
    exit 1
    ;;
esac

if [ "$path" = "-" ]; then
  program=$(command -v "$package")
else
  program=$path
fi
reported=$("$program" --version | head -1)
echo "$reported"
# a release build reports "TShark (Wireshark) 4.2.5 (v4.2.5-0-g...)." or, from a tarball, "TShark (Wireshark) 4.2.5."
case "$reported" in
  *" $version "*|*" $version"|*" $version.") ;;
  *)
    echo "install-oracle: $program reports \"$reported\", not the pinned $version" >&2
    exit 1
    ;;
esac
