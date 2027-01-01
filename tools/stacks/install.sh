#!/usr/bin/env bash
# Installs the black-box stacks of tools/stacks/oracles.tsv for the runner's platform under a prefix and builds the
# drivers the stacks tests run: coturn's turnserver, and parley-pion, parley-aiortc and parley-libdatachannel from
# tools/stacks/<stack>/. Every download is checked against its pinned sha256, the libdatachannel checkout against its
# pinned commit, the Go modules against go.sum and the checksum database, and the Python packages against the hashes
# of requirements.txt, before anything is built from them.
#
# It then writes <prefix>/versions.tsv (tool, pinned version, version the installed tool reports) and fails if any
# differs; on CI it also appends that table to the job summary and writes the variables the tests read
# (PARLEY_STACKS_COTURN, PARLEY_STACKS_PION, PARLEY_STACKS_AIORTC, PARLEY_STACKS_LIBDATACHANNEL) to GITHUB_ENV.
#
# Usage: tools/stacks/install.sh <prefix> [stack...]
#   stack  coturn, pion, aiortc or libdatachannel; all of them when none is named
# Needs: bash, curl, git, sha256sum, tar, sudo apt-get (the apt row), and for aiortc the python3 of the pinned version
# on the PATH (actions/setup-python). Runs on linux-x64 only, the platform the stacks job runs on.
set -euo pipefail

if [[ $# -lt 1 ]]; then
    echo "usage: $0 <prefix> [coturn|pion|aiortc|libdatachannel]..." >&2
    exit 2
fi
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
table="$root/tools/stacks/oracles.tsv"
prefix="$(mkdir -p "$1" && cd "$1" && pwd)"
shift
stacks=("$@")
if [[ ${#stacks[@]} -eq 0 ]]; then
    stacks=(coturn pion aiortc libdatachannel)
fi
platform="linux-x64"
if [[ "$(uname -s)-$(uname -m)" != "Linux-x86_64" ]]; then
    echo "the stacks are pinned for $platform only, not $(uname -s)-$(uname -m)" >&2
    exit 1
fi
mkdir -p "$prefix/bin" "$prefix/downloads" "$prefix/src"
versions="$prefix/versions.tsv"
printf 'tool\tpinned\treported\n' > "$versions"
mismatches=0

# The cell of column $2 (1-based) of the row of tool $1
cell() {
    awk -F'\t' -v platform="$platform" -v tool="$1" -v column="$2" \
        '$1 == platform && $2 == tool { print $column; found = 1; exit } END { exit !found }' "$table" \
        || { echo "oracles.tsv has no $platform row for $1" >&2; exit 1; }
}

# Records a tool's pinned and reported version, counting a mismatch
record() {
    printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "$versions"
    if [[ "$2" != "$3" ]]; then
        echo "error: $1 reports $3, but oracles.tsv pins $2" >&2
        mismatches=$((mismatches + 1))
    fi
}

# Downloads the source of tool $1 and checks its pinned sha256, printing the file
fetch() {
    local source pin file
    source="$(cell "$1" 5)"
    pin="$(cell "$1" 6)"
    file="$prefix/downloads/$1-$(cell "$1" 3)"
    if [[ ! -f "$file" ]] || ! echo "$pin  $file" | sha256sum --check --status; then
        curl -fsSL --retry 3 -o "$file.part" "$source"
        mv "$file.part" "$file"
    fi
    if ! echo "$pin  $file" | sha256sum --check --status; then
        echo "error: $source does not have the sha256 $pin that oracles.tsv pins" >&2
        sha256sum "$file" >&2
        exit 1
    fi
    echo "$file"
}

# Exports a variable for the steps after this one
export_variable() {
    if [[ -n "${GITHUB_ENV:-}" ]]; then
        echo "$1=$2" >> "$GITHUB_ENV"
    fi
    echo "$1=$2"
}

install_packages() {
    sudo apt-get update -q
    # shellcheck disable=SC2046
    sudo apt-get install -y --no-install-recommends $(cell ubuntu 5)
    for package in $(cell ubuntu 5); do
        printf 'apt:%s\t-\t%s\n' "$package" "$(dpkg-query -W -f='${Version}' "$package")" >> "$versions"
    done
}

install_coturn() {
    local archive directory
    archive="$(fetch coturn)"
    directory="$prefix/src/coturn"
    rm -rf "$directory"
    mkdir -p "$directory"
    tar -xzf "$archive" -C "$directory" --strip-components 1
    cmake -S "$directory" -B "$directory/build" -DCMAKE_BUILD_TYPE=Release
    cmake --build "$directory/build" --target turnserver -j "$(nproc)"
    install -m 755 "$directory/build/bin/turnserver" "$prefix/bin/turnserver"
    record coturn "$(cell coturn 3)" "$("$prefix/bin/turnserver" --version | head -n 1 | tr -d '\r')"
    export_variable PARLEY_STACKS_COTURN "$prefix/bin/turnserver"
}

install_go() {
    local archive
    archive="$(fetch go)"
    rm -rf "$prefix/go"
    tar -xzf "$archive" -C "$prefix"
    record go "go$(cell go 3)" "$("$prefix/go/bin/go" env GOVERSION)"
}

install_pion() {
    install_go
    local module="$root/tools/stacks/pion"
    for tool in pion-webrtc pion-ice pion-sctp pion-datachannel pion-dtls; do
        local path version sum
        path="$(cell "$tool" 5)"
        version="$(cell "$tool" 3)"
        sum="$(cell "$tool" 6)"
        if ! awk -v path="$path" -v version="$version" '$1 == path && $2 == version { found = 1 } END { exit !found }' \
                "$module/go.mod"; then
            echo "error: tools/stacks/pion/go.mod does not require $path $version, which oracles.tsv pins" >&2
            exit 1
        fi
        if ! grep -qF "$path $version $sum" "$module/go.sum"; then
            echo "error: tools/stacks/pion/go.sum does not hold $path $version $sum, which oracles.tsv pins" >&2
            exit 1
        fi
    done
    (
        cd "$module"
        export GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOPATH="$prefix/gopath" GOCACHE="$prefix/gocache"
        "$prefix/go/bin/go" build -trimpath -o "$prefix/bin/parley-pion" .
    )
    local ready
    ready="$(first_line "$prefix/bin/parley-pion")"
    for tool in pion-webrtc:version pion-sctp:sctp pion-ice:ice pion-dtls:dtls; do
        record "${tool%%:*}" "$(cell "${tool%%:*}" 3)" "$(field "$ready" "${tool##*:}")"
    done
    ready="$(first_line "$prefix/bin/parley-pion" -mode sctp -remote 127.0.0.1:9)"
    record pion-datachannel "$(cell pion-datachannel 3)" "$(field "$ready" datachannel)"
    export_variable PARLEY_STACKS_PION "$prefix/bin/parley-pion"
}

# The first line a driver writes, its ready line, when told to quit at once; the whole output is read, so the driver
# never writes into a closed pipe
first_line() {
    local output
    output="$(echo quit | "$@")"
    echo "${output%%$'\n'*}"
}

# The value of field $2 of the protocol line $1
field() {
    tr ' ' '\n' <<< "$1" | sed -n "s/^$2=//p" | head -n 1
}

install_aiortc() {
    local python="${PYTHON:-python3}"
    record python "$(cell python 3)" "$("$python" -c 'import platform; print(platform.python_version())')"
    rm -rf "$prefix/aiortc"
    "$python" -m venv "$prefix/aiortc"
    "$prefix/aiortc/bin/python" -m pip install --disable-pip-version-check --no-deps --require-hashes \
        --only-binary=:all: -r "$root/tools/stacks/aiortc/requirements.txt"
    "$prefix/aiortc/bin/python" -m pip check
    cat > "$prefix/bin/parley-aiortc" <<LAUNCHER
#!/usr/bin/env bash
exec "$prefix/aiortc/bin/python" -I "$root/tools/stacks/aiortc/driver.py" "\$@"
LAUNCHER
    chmod 755 "$prefix/bin/parley-aiortc"
    local ready
    ready="$(first_line "$prefix/bin/parley-aiortc")"
    record aiortc "$(cell aiortc 3)" "$(field "$ready" version)"
    export_variable PARLEY_STACKS_AIORTC "$prefix/bin/parley-aiortc"
}

install_libdatachannel() {
    local repository commit version directory tagged
    repository="$(cell libdatachannel 5)"
    commit="$(cell libdatachannel 6)"
    version="$(cell libdatachannel 3)"
    tagged="$(git ls-remote "$repository" "refs/tags/v$version^{}" | cut -f 1)"
    if [[ "$tagged" != "$commit" ]]; then
        echo "error: the tag v$version of $repository names $tagged, but oracles.tsv pins $commit" >&2
        exit 1
    fi
    directory="$prefix/src/libdatachannel"
    rm -rf "$directory"
    git init -q "$directory"
    git -C "$directory" fetch -q --depth 1 "$repository" "$commit"
    git -C "$directory" -c advice.detachedHead=false checkout -q FETCH_HEAD
    git -C "$directory" submodule update -q --init --recursive --depth 1
    git -C "$directory" submodule status --recursive | while read -r line; do
        printf 'libdatachannel-submodule:%s\t-\t%s\n' "$(awk '{ print $2 }' <<< "$line")" \
            "$(awk '{ print $1 }' <<< "$line" | tr -d '+-')" >> "$versions"
    done
    cmake -S "$root/tools/stacks/libdatachannel" -B "$prefix/src/libdatachannel-driver" \
        -DCMAKE_BUILD_TYPE=Release -DLIBDATACHANNEL_SOURCE="$directory"
    cmake --build "$prefix/src/libdatachannel-driver" --target parley-libdatachannel -j "$(nproc)"
    install -m 755 "$prefix/src/libdatachannel-driver/parley-libdatachannel" "$prefix/bin/parley-libdatachannel"
    local ready
    ready="$(first_line "$prefix/bin/parley-libdatachannel")"
    record libdatachannel "$version" "$(field "$ready" version)"
    export_variable PARLEY_STACKS_LIBDATACHANNEL "$prefix/bin/parley-libdatachannel"
}

install_packages
for stack in "${stacks[@]}"; do
    case "$stack" in
        coturn) install_coturn ;;
        pion) install_pion ;;
        aiortc) install_aiortc ;;
        libdatachannel) install_libdatachannel ;;
        *) echo "unknown stack $stack" >&2; exit 2 ;;
    esac
done

if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    {
        echo "### Stacks"
        echo
        echo "| tool | pinned | reported |"
        echo "|---|---|---|"
        tail -n +2 "$versions" | awk -F'\t' '{ printf "| %s | %s | %s |\n", $1, $2, $3 }'
    } >> "$GITHUB_STEP_SUMMARY"
fi
cat "$versions"
if [[ "$mismatches" -gt 0 ]]; then
    exit 1
fi
