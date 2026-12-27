#!/usr/bin/env bash
# Runs the tests that depend on timers and on the scheduler under CPU contention, several rounds in a row, and fails
# when any of them fails in any round.
#
# usage: bash .github/scripts/contention.sh <job name> [rounds]
#
# The tests run in a JVM that believes it has two processors (-XX:ActiveProcessorCount=2, through the pom's
# parley.test.jvmArgs) while twice as many busy loops as the host has processors compete with it, so a test that only
# passes on an idle machine fails here, with its message and the time each test took in each round, instead of now and
# then on a loaded runner. Surefire reruns nothing (pom.xml), and each round is accounted for by
# .github/scripts/test-accounting.py; the outcomes of round k are written to target/contention/outcomes/<job>-round-k.tsv,
# and the reports, the accounting and the Maven log of each round under target/contention/round-k.
#
# TESTS holds every test class that asks it/RealtimeTimer (WorkflowConfigTest checks it against the sources), and
# the classes that failed now and then under load: on CI, and SctpTransportResetBoundsTest in a local run of the
# whole suite on a loaded host (refusedOpens timed out waiting for the refused channels to close; alone it passes).
set -euo pipefail

TESTS="SctpTransportPeerLoadTest,PeerConnectionScenariosTest,VideoRepairOverLongRoundTripTest,AudioPlayoutsTest,DtmfInterToneGapTest,PeerContractsTest,RetransmissionHistoryShorterThanRoundTripTest,ActiveTcpSourceAddressTest,ReadmeSamplesTest,RedBlockPlacementCpuTest,SctpTransportResetBoundsTest"

job=${1:?usage: contention.sh <job name> [rounds]}
rounds=${2:-3}
python="$(command -v python3 || command -v python)"
cores="$(getconf _NPROCESSORS_ONLN 2>/dev/null || nproc 2>/dev/null || echo "${NUMBER_OF_PROCESSORS:-2}")"
burners=$((cores * 2))

# compiled before the busy loops start, so the rounds measure the tests and not the compiler
mvn -B -ntp test-compile

pids=()
stop() {
    if [ "${#pids[@]}" -gt 0 ]; then
        kill "${pids[@]}" 2>/dev/null || true
    fi
}
trap stop EXIT
for _ in $(seq 1 "$burners"); do
    (while :; do :; done) &
    pids+=($!)
done
echo "contention: $burners busy loops on $cores processors, $rounds rounds of $TESTS"

rm -rf target/contention
mkdir -p target/contention/outcomes
failed=0
for round in $(seq 1 "$rounds"); do
    directory="target/contention/round-$round"
    mkdir -p "$directory"
    rm -rf target/surefire-reports target/test-accounting
    started=$(date +%s)
    # failures are left to the accounting, so every round runs
    mvn -B -ntp test "-Dtest=$TESTS" -Dmaven.test.failure.ignore=true "-Dparley.test.jvmArgs=-XX:ActiveProcessorCount=2" \
        > "$directory/maven.log" 2>&1 || failed=1
    echo "round $round: $(($(date +%s) - started)) s"
    grep -E "Tests run:|FAIL|ERROR\]" "$directory/maven.log" | tail -20 || true
    if [ -d target/surefire-reports ]; then
        mv target/surefire-reports "$directory/surefire-reports"
    fi
    if [ -d target/test-accounting ]; then
        mv target/test-accounting "$directory/test-accounting"
    fi
    "$python" .github/scripts/test-accounting.py check --job "$job-round-$round" --log "$directory/maven.log" \
        --reports "$directory/surefire-reports" --accounting "$directory/test-accounting" \
        --out "target/contention/outcomes/$job-round-$round.tsv" || failed=1
done
stop
"$python" .github/scripts/test-accounting.py rounds --classes "$TESTS" target/contention/outcomes/"$job"-round-*.tsv || failed=1
exit "$failed"
