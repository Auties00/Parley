#!/usr/bin/env bash
# Lists, in the job summary and the log, every thread dump the hang watchdog wrote (target/thread-dumps/*-analysis.txt,
# whose first line says why it was taken) and every lock-order summary of a test JVM (target/lock-order/summary-*.txt).
# Prints nothing when there is none; never fails the job, whose result the tests decide.
set -u
summary="${GITHUB_STEP_SUMMARY:-/dev/null}"
shopt -s nullglob
dumps=(target/thread-dumps/*-analysis.txt)
if ((${#dumps[@]} > 0)); then
  {
    echo "### Thread dumps (${#dumps[@]})"
    for dump in "${dumps[@]}"; do
      echo "- \`$(basename "$dump")\`: $(head -n 1 "$dump")"
    done
  } | tee -a "$summary"
fi
for file in target/lock-order/summary-*.txt; do
  {
    echo "### Lock-order checker: $(basename "$file")"
    echo '```'
    cat "$file"
    echo '```'
  } | tee -a "$summary"
done
exit 0
