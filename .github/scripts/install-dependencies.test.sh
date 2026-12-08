#!/usr/bin/env bash
# Tests install-dependencies.sh against throwaway repositories, without the network or Maven: a pinned commit no
# branch of the repository holds must stop the script with a message naming it, a reachable one must pass --check,
# and the install must skip the dependency's tests only without --test; --check-local must fail on a pin that lags,
# or is not an ancestor of, the clone a local jar was built from, or on a clone with uncommitted changes. A stub mvn on
# the PATH records its arguments.
#
# Usage: .github/scripts/install-dependencies.test.sh
set -euo pipefail

script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/install-dependencies.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0

git_quiet() {
    git -c user.name=test -c user.email=test@example.invalid -c init.defaultBranch=main "$@" > /dev/null
}

# A repository whose published branch holds one commit building fake 1.0.1-SNAPSHOT, plus a commit only an
# unpublished clone holds
git_quiet init "$work/published"
printf '<project>\n  <version>1.0.1-SNAPSHOT</version>\n</project>\n' > "$work/published/pom.xml"
git_quiet -C "$work/published" add pom.xml
git_quiet -C "$work/published" commit -m published
reachable="$(git -C "$work/published" rev-parse HEAD)"
git_quiet clone "$work/published" "$work/local"
echo change >> "$work/local/pom.xml"
git_quiet -C "$work/local" commit -am unpublished
unreachable="$(git -C "$work/local" rev-parse HEAD)"
git -C "$work/published" config uploadpack.allowAnySHA1InWant true

# A copy of Parley's layout pinning fake at 1.0.1-SNAPSHOT to `commit`
root_for() {
    local root="$work/root-$1"
    mkdir -p "$root/.github/scripts"
    cp "$script" "$root/.github/scripts/"
    printf '<project>\n  <properties>\n    <fake.version>1.0.1-SNAPSHOT</fake.version>\n  </properties>\n</project>\n' \
        > "$root/pom.xml"
    printf 'fake fake.version file://%s %s\n' "$work/published" "$2" > "$root/.github/dependencies.txt"
    echo "$root"
}

expect() {
    local name="$1" want_status="$2" want_text="$3"; shift 3
    local status=0 output
    output="$("$@" 2>&1)" || status=$?
    if [[ "$status" != "$want_status" || "$output" != *"$want_text"* ]]; then
        echo "FAIL $name: exit $status, output:"
        echo "$output" | sed 's/^/    /'
        failures=$((failures + 1))
    else
        echo "ok   $name"
    fi
}

root="$(root_for unreachable "$unreachable")"
expect "an unpublished commit stops the script and is named" 1 "fake commit $unreachable" \
    env WORK_DIRECTORY="$work/w1" bash "$root/.github/scripts/install-dependencies.sh"
expect "the check mode reports it too" 1 "Publish the branch that holds it" \
    env WORK_DIRECTORY="$work/w2" bash "$root/.github/scripts/install-dependencies.sh" --check

root="$(root_for reachable "$reachable")"
expect "a reachable commit passes the check" 0 "$reachable is reachable and builds 1.0.1-SNAPSHOT" \
    env WORK_DIRECTORY="$work/w3" bash "$root/.github/scripts/install-dependencies.sh" --check

# A stub mvn that records the arguments of each call, one call per line
mkdir -p "$work/bin"
printf '#!/usr/bin/env bash\necho "$*" >> "%s"\n' "$work/mvn-calls" > "$work/bin/mvn"
chmod +x "$work/bin/mvn"

rm -f "$work/mvn-calls"
expect "the plain install builds the pinned commit" 0 "" \
    env PATH="$work/bin:$PATH" WORK_DIRECTORY="$work/w4" bash "$root/.github/scripts/install-dependencies.sh"
expect "the plain install skips the dependency's tests" 0 "-DskipTests install" cat "$work/mvn-calls"

rm -f "$work/mvn-calls"
expect "--test builds the pinned commit" 0 "testing and installing fake 1.0.1-SNAPSHOT" \
    env PATH="$work/bin:$PATH" WORK_DIRECTORY="$work/w5" bash "$root/.github/scripts/install-dependencies.sh" --test
expect "--test runs the dependency's tests" 1 "" \
    grep -q -e '-DskipTests' "$work/mvn-calls"
expect "--test installs the dependency" 0 "install" cat "$work/mvn-calls"

# The clone a jar was installed from holds a fix the pin lacks: the case of a library change adopted without its pin
root="$(root_for stale "$reachable")"
expect "--check-local fails on a pin behind the clone" 1 "pin $unreachable"     env FAKE_CLONE="$work/local" bash "$root/.github/scripts/install-dependencies.sh" --check-local
expect "--check-local lists the commits the pin lacks" 1 "unpublished"     env FAKE_CLONE="$work/local" bash "$root/.github/scripts/install-dependencies.sh" --check-local
expect "--check-local skips a dependency without a clone" 0 "FAKE_CLONE is not set, skipped"     env -u FAKE_CLONE bash "$root/.github/scripts/install-dependencies.sh" --check-local

root="$(root_for current "$unreachable")"
expect "--check-local passes on the clone's HEAD, without the network" 0 "$unreachable is the HEAD of FAKE_CLONE"     env FAKE_CLONE="$work/local" bash "$root/.github/scripts/install-dependencies.sh" --check-local

git_quiet clone "$work/published" "$work/diverged"
echo other >> "$work/diverged/pom.xml"
git_quiet -C "$work/diverged" commit -am diverged
expect "--check-local fails on a pin that is not an ancestor of the clone" 1 "is not an ancestor"     env FAKE_CLONE="$work/diverged" bash "$root/.github/scripts/install-dependencies.sh" --check-local

echo dirty >> "$work/local/pom.xml"
expect "--check-local fails on a clone with uncommitted changes" 1 "uncommitted changes"     env FAKE_CLONE="$work/local" bash "$root/.github/scripts/install-dependencies.sh" --check-local
git -C "$work/local" checkout -q -- pom.xml

exit "$failures"
