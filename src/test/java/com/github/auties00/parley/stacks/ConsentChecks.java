package com.github.auties00.parley.stacks;

import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;

/// Reads the consent freshness checks of RFC 7675 out of what a [UdpTap] saw, and judges their pacing by section 5.1:
/// a check every 5 seconds, randomized to 0.8 to 1.2 times that, so consecutive checks of one pair are 4 to 6 seconds
/// apart.
///
/// A consent check is a STUN Binding request (RFC 8489, read by [StunReading], never Parley's codec) from the client
/// to the server; a retransmission repeats its transaction ID and is not a new check. A check may carry USE-CANDIDATE:
/// a controlling agent may repeat its nomination on the consent checks of the selected pair, so the flag does not tell
/// consent from ICE, and a window that starts once the pair is selected holds consent checks only.
final class ConsentChecks {
    /// The shortest interval RFC 7675 section 5.1 allows between two checks: 0.8 times the 5 s base.
    static final Duration SHORTEST = Duration.ofMillis(4000);

    /// The longest interval RFC 7675 section 5.1 allows between two checks: 1.2 times the 5 s base.
    static final Duration LONGEST = Duration.ofMillis(6000);

    /// How far a measured interval may stray from the RFC range for the scheduling of the two JVM threads and the
    /// tap's own thread, which on a loaded runner wake up late by tens of milliseconds; not an RFC value.
    static final Duration SLACK = Duration.ofMillis(250);

    private ConsentChecks() {
    }

    /// {@return the times the tap first saw each consent check from the client on `clientPort`, received within
    /// `[from, to]` (in [System#nanoTime()]), in order}
    static List<Long> times(List<UdpTap.Seen> seen, int clientPort, long from, long to) {
        var transactions = new HashSet<String>();
        var result = new ArrayList<Long>();
        for (var each : seen) {
            if (!each.toServer() || each.client().getPort() != clientPort || each.nanos() - from < 0
                    || each.nanos() - to > 0) {
                continue;
            }
            var message = each.message();
            if (!message.is(StunReading.BINDING, StunReading.REQUEST)) {
                continue;
            }
            if (transactions.add(message.transactionId())) {
                result.add(each.nanos());
            }
        }
        return result;
    }

    /// {@return how many datagrams that are not STUN (DTLS records, which carry the application's data, RFC 7983)
    /// each client port sent to the server within `[from, to]`, by port}
    ///
    /// The port that carries the data is the client's end of the pair in use, the pair RFC 7675 requires consent
    /// for, read from the wire rather than from what either end reports.
    static java.util.SortedMap<Integer, Integer> dataPorts(List<UdpTap.Datagram> datagrams, long from, long to) {
        var result = new java.util.TreeMap<Integer, Integer>();
        for (var datagram : datagrams) {
            if (!datagram.toServer() || datagram.nanos() - from < 0 || datagram.nanos() - to > 0
                    || StunReading.parse(datagram.data()).isPresent()) {
                continue;
            }
            result.merge(datagram.client().getPort(), 1, Integer::sum);
        }
        return result;
    }

    /// Fails unless `times` holds at least `atLeast` checks and every two consecutive ones are [#SHORTEST] to
    /// [#LONGEST] apart, give or take [#SLACK].
    ///
    /// @param times   the times of the checks, in [System#nanoTime()], in order
    /// @param atLeast how many checks the window must hold
    /// @param what    what the checks are, for the failure message
    static void judge(List<Long> times, int atLeast, String what) {
        if (times.size() < atLeast) {
            throw new AssertionError(what + ": " + times.size() + " consent checks, fewer than the " + atLeast
                    + " a check every " + LONGEST.toMillis() + " ms at most gives (RFC 7675 5.1)");
        }
        var intervals = new ArrayList<Long>();
        for (var index = 1; index < times.size(); index++) {
            intervals.add((times.get(index) - times.get(index - 1)) / 1_000_000);
        }
        for (var interval : intervals) {
            if (interval < SHORTEST.minus(SLACK).toMillis() || interval > LONGEST.plus(SLACK).toMillis()) {
                throw new AssertionError(what + ": consent checks " + interval + " ms apart, outside the "
                        + SHORTEST.toMillis() + " to " + LONGEST.toMillis() + " ms of RFC 7675 5.1 (give or take "
                        + SLACK.toMillis() + " ms); intervals " + intervals);
            }
        }
    }
}
