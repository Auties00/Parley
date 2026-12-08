#!/usr/bin/env bash
# Installs into the local Maven repository every dependency pom.xml pins at a -SNAPSHOT version, built from the commit
# .github/dependencies.txt names, so a fresh clone or a CI runner can build Parley before srtp and sctp release the
# versions it needs. A dependency pinned at a release version is left to Maven Central.
#
# Every pinned commit must be reachable from its repository: a commit that exists only on an unpublished local branch
# cannot be fetched by a runner, and the script then stops naming it, before anything is built.
#
# A pinned -SNAPSHOT is a commit no release of the dependency has vouched for, and neither srtp nor sctp runs a CI of
# its own, so --test runs the dependency's own test suite before installing it; ci.yml's test job passes it, so every
# pinned commit is tested on every system Parley is, and the other jobs install without it.
#
# A pin can also go stale without breaking either check above: the library gains a fix on its branch, the fix is
# installed into a local repository from a clone of that branch, Parley starts relying on it, and the pin still names
# the commit before it, which builds the same -SNAPSHOT version. --check-local compares each pin with the clone the
# local jar was built from, so a commit that adopts a library fix can prove that it pinned it.
#
# Usage: .github/scripts/install-dependencies.sh [--check | --check-local | --test]
#   --check        only checks that every pinned -SNAPSHOT commit can be fetched and builds the pinned version;
#                  installs nothing (run it before landing a commit that changes a pin)
#   --check-local  only checks that every pinned -SNAPSHOT commit is the HEAD of the clone <ARTIFACT>_CLONE names,
#                  without the network; fails when a clone holds commits the pin lacks or uncommitted changes to
#                  tracked files, and skips a dependency whose <ARTIFACT>_CLONE is unset (run it before landing a
#                  commit that relies on a library change installed from a local clone)
#   --test         runs each pinned -SNAPSHOT's test suite and installs it only when the suite passes
# Environment:
#   <ARTIFACT>_REPOSITORY  overrides the repository of one dependency (SRTP_REPOSITORY, SCTP_REPOSITORY), such as a
#                          local clone that holds the pinned commit
#   <ARTIFACT>_CLONE       the local clone whose HEAD --check-local compares with the pin (SRTP_CLONE, SCTP_CLONE)
#   MAVEN_ARGS             extra Maven arguments, read by Maven itself (-o, -Dmaven.repo.local=...)
#   WORK_DIRECTORY         where the dependencies are checked out (default: a temporary directory)
set -euo pipefail

check=false
check_local=false
test=false
case "${1:-}" in
    '') ;;
    --check) check=true ;;
    --check-local) check_local=true ;;
    --test) test=true ;;
    *) echo "usage: $0 [--check | --check-local | --test]" >&2; exit 2 ;;
esac

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
pins="$root/.github/dependencies.txt"
work="${WORK_DIRECTORY:-$(mktemp -d)}"
stale=0

# The value of a property of Parley's pom.xml
property() {
    sed -n "s:.*<$1>\(.*\)</$1>.*:\1:p" "$root/pom.xml" | head -n 1
}

while read -r artifact name repository commit; do
    case "$artifact" in ''|'#'*) continue ;; esac
    commit="${commit%$'\r'}"
    version="$(property "$name")"
    if [[ -z "$version" ]]; then
        echo "pom.xml has no <$name> property" >&2
        exit 1
    fi
    if [[ "$version" != *-SNAPSHOT ]]; then
        echo "$artifact $version is a release, resolved from Maven Central"
        continue
    fi
    if [[ "$check_local" == true ]]; then
        clone_variable="$(echo "${artifact}_CLONE" | tr '[:lower:]-' '[:upper:]_')"
        clone="${!clone_variable:-}"
        if [[ -z "$clone" ]]; then
            echo "$artifact $version: $clone_variable is not set, skipped"
            continue
        fi
        head="$(git -C "$clone" rev-parse HEAD)"
        if [[ "$head" != "$commit" ]]; then
            if git -C "$clone" merge-base --is-ancestor "$commit" "$head" 2> /dev/null; then
                {
                    echo "error: .github/dependencies.txt pins $artifact $commit, but $clone_variable ($clone) is at"
                    echo "       $head, which adds:"
                    git -C "$clone" log --format='         %h %<(100,trunc)%s' "$commit..$head"
                    echo "       A jar installed from that clone is not what CI builds; pin $head."
                } >&2
            else
                {
                    echo "error: .github/dependencies.txt pins $artifact $commit, which is not an ancestor of the HEAD"
                    echo "       $head of $clone_variable ($clone); pin the commit the installed jar was built from."
                } >&2
            fi
            stale=$((stale + 1))
            continue
        fi
        if [[ -n "$(git -C "$clone" status --porcelain --untracked-files=no)" ]]; then
            echo "error: $clone_variable ($clone) is at the pinned $commit but has uncommitted changes to tracked files" >&2
            stale=$((stale + 1))
            continue
        fi
        echo "$artifact $version: $commit is the HEAD of $clone_variable"
        continue
    fi
    override="$(echo "${artifact}_REPOSITORY" | tr '[:lower:]-' '[:upper:]_')"
    repository="${!override:-$repository}"
    directory="$work/$artifact"
    echo "fetching $artifact $version from $repository at $commit"
    rm -rf "$directory"
    git init -q "$directory"
    if ! git -C "$directory" fetch -q --depth 1 "$repository" "$commit"; then
        {
            echo "error: $artifact commit $commit, which .github/dependencies.txt pins for $version, cannot be fetched"
            echo "       from $repository."
            echo "       Publish the branch that holds it, or release $artifact and pin the release in pom.xml, or set"
            echo "       $override to a clone that holds it."
        } >&2
        exit 1
    fi
    git -C "$directory" -c advice.detachedHead=false checkout -q FETCH_HEAD
    built="$(grep -m 1 -o '<version>[^<]*</version>' "$directory/pom.xml" | sed 's:</*version>::g')"
    if [[ "$built" == '${revision}' ]]; then
        built="$(sed -n 's:.*<revision>\(.*\)</revision>.*:\1:p' "$directory/pom.xml" | head -n 1)"
    fi
    if [[ "$built" != "$version" ]]; then
        echo "$artifact at $commit builds $built, but pom.xml pins $version; update .github/dependencies.txt" >&2
        exit 1
    fi
    if [[ "$check" == true ]]; then
        echo "$artifact $version: $commit is reachable and builds $built"
        continue
    fi
    if [[ "$test" == true ]]; then
        echo "testing and installing $artifact $version"
        mvn -B -ntp -f "$directory/pom.xml" install
    else
        mvn -B -ntp -f "$directory/pom.xml" -DskipTests install
    fi
done < "$pins"
exit "$((stale > 0 ? 1 : 0))"
