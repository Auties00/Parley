#!/usr/bin/env bash
# Builds the oracle programs tools/oracles/oracles.tsv pins from their source releases into a prefix, checking each
# download against its pinned sha256, then checks that every program it provides reports the pinned version. For the
# CI job of the DTLS and SRTP matrix on Ubuntu; the build needs a C compiler, make, pkg-config and libgmp-dev.
#
# Usage: tools/oracles/install.sh <prefix> [name...]
#   <prefix>  where the programs are installed; put <prefix>/bin on PATH and <prefix>/lib on LD_LIBRARY_PATH
#   name      the rows to build (default: every row), each after the rows its "needs" column names
set -euo pipefail

prefix="${1:?usage: $0 <prefix> [name...]}"
shift
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
pins="$root/tools/oracles/oracles.tsv"
work="$(mktemp -d)"
jobs="$(nproc 2> /dev/null || echo 2)"
mkdir -p "$prefix"
prefix="$(cd "$prefix" && pwd)"
export PKG_CONFIG_PATH="$prefix/lib/pkgconfig:$prefix/lib64/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
export LD_LIBRARY_PATH="$prefix/lib:$prefix/lib64${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export PATH="$prefix/bin:$PATH"

# The column of a row: name version source sha256 provides needs
column() {
    awk -F'\t' -v name="$1" -v index_="$2" '!/^#/ && $1 == name { print $index_ }' "$pins"
}

# Downloads and unpacks the source of a row, checking its sha256; prints the source directory
fetch() {
    local name="$1" source sha archive
    source="$(column "$name" 3)"
    sha="$(column "$name" 4)"
    archive="$work/$(basename "$source")"
    curl -fsSL --retry 3 -o "$archive" "$source"
    echo "$sha  $archive" | sha256sum -c - > /dev/null
    mkdir -p "$work/$name"
    tar -xf "$archive" -C "$work/$name" --strip-components 1
    echo "$work/$name"
}

build() {
    local name="$1" directory
    directory="$(fetch "$name")"
    cd "$directory"
    case "$name" in
        nettle)
            ./configure --prefix="$prefix" --libdir="$prefix/lib" --disable-documentation --enable-shared
            make -j"$jobs"
            make install
            ;;
        openssl)
            ./Configure --prefix="$prefix" --libdir=lib no-docs no-tests
            make -j"$jobs"
            make install_sw
            ;;
        gnutls)
            ./configure --prefix="$prefix" --libdir="$prefix/lib" --with-included-libtasn1 \
                --with-included-unistring --without-p11-kit --without-tpm --without-tpm2 --without-idn \
                --without-zlib --without-brotli --without-zstd --disable-doc --disable-manpages --disable-tests \
                --disable-guile --disable-nls --disable-full-test-suite
            make -j"$jobs"
            make install
            ;;
        ffmpeg)
            # what the SRTP matrix runs: the mulaw and SDP inputs, the RTP and mulaw outputs, SRTP over UDP; the raw
            # mu-law format (-f mulaw) is the pcm_mulaw demuxer and muxer of configure
            ./configure --prefix="$prefix" --disable-everything --disable-autodetect --disable-doc --disable-x86asm \
                --enable-protocol=file,udp,rtp,srtp --enable-demuxer=pcm_mulaw,sdp,rtp --enable-muxer=rtp,pcm_mulaw \
                --enable-decoder=pcm_mulaw --enable-encoder=pcm_mulaw
            make -j"$jobs"
            make install
            ;;
        *)
            echo "no recipe for $name" >&2
            exit 1
            ;;
    esac
    cd "$root"
}

if [[ $# -eq 0 ]]; then
    set -- $(awk -F'\t' '!/^#/ && NF > 0 { print $1 }' "$pins")
fi
built=" "
for name in "$@"; do
    for need in $(column "$name" 6 | tr ',' ' '); do
        if [[ "$need" != "-" && "$built" != *" $need "* ]]; then
            build "$need"
            built="$built$need "
        fi
    done
    if [[ "$built" != *" $name "* ]]; then
        build "$name"
        built="$built$name "
    fi
done

# Every program a built row provides reports the pinned version
status=0
for name in $built; do
    version="$(column "$name" 2)"
    for program in $(column "$name" 5 | tr ',' ' '); do
        [[ "$program" == "-" ]] && continue
        case "$program" in
            openssl) reported="$("$prefix/bin/openssl" version | awk '{ print $2 }')" ;;
            ffmpeg) reported="$("$prefix/bin/ffmpeg" -hide_banner -version | awk 'NR == 1 { print $3 }')" ;;
            *) reported="$("$prefix/bin/$program" --version | awk 'NR == 1 { print $2 }')" ;;
        esac
        if [[ "$reported" != "$version" && "$reported" != "n$version" ]]; then
            echo "$program reports $reported, $pins pins $version" >&2
            status=1
        else
            echo "$program $reported"
        fi
    done
done
exit "$status"
