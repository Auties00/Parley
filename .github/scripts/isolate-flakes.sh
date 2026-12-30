#!/usr/bin/env bash
# Runs each class of .github/flaky-classes.txt that failed in the suite alone, three times, on this runner after the
# suite, and writes target/isolation/<SimpleName>-alone.log for each: a stamp line naming the class, the commit and that
# no bug was planted, then the Maven output of the three runs. A flake passes alone; a regression with a flake's message
# fails alone too, so the logs tell the two apart (the known-failures matcher reads them, and checks the stamp).
#
# Usage: isolate-flakes.sh <commit> [<maven arguments>...]
# It never fails the job: the suite's failure already did, and these runs only explain it.
set -uo pipefail
COMMIT="$1"
shift
LIST="$(dirname "$0")/../flaky-classes.txt"
OUT=target/isolation
mkdir -p "$OUT"
# the suite's reports and accounting were uploaded before; the runs here keep theirs apart
mv target/surefire-reports target/surefire-reports.suite 2>/dev/null || true
while read -r class; do
  case "$class" in ''|'#'*) continue ;; esac
  report="target/surefire-reports.suite/TEST-$class.xml"
  [ -f "$report" ] || continue
  if ! grep -q '<failure\|<error' "$report"; then
    continue
  fi
  simple="${class##*.}"
  log="$OUT/$simple-alone.log"
  echo "# isolation: $class alone, 3 runs, at commit $COMMIT, plants none" > "$log"
  for round in 1 2 3; do
    mvn -B -ntp test "-Dtest=$simple" -Dsurefire.failIfNoSpecifiedTests=false -Dmaven.test.failure.ignore=true \
      -Dparley.test.accounting=off "$@" >> "$log" 2>&1
    echo "# isolation: round $round ended" >> "$log"
  done
  echo "isolated $class: $(grep -c "Tests run:.*-- in $class\$" "$log") runs"
done < "$LIST"
rm -rf target/surefire-reports
mv target/surefire-reports.suite target/surefire-reports 2>/dev/null || true
exit 0
