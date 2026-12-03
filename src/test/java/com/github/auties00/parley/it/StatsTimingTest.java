package com.github.auties00.parley.it;

import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.stats.IceCandidatePairStats;
import com.github.auties00.parley.stats.IceCandidateStats;
import com.github.auties00.parley.stats.InboundRtpStreamStats;
import com.github.auties00.parley.stats.PeerConnectionStats;
import com.github.auties00.parley.stats.RtcStats;
import com.github.auties00.parley.stats.RemoteInboundRtpStreamStats;
import com.github.auties00.parley.stats.RemoteOutboundRtpStreamStats;
import com.github.auties00.parley.stats.StatsReport;
import com.github.auties00.parley.stats.TransportStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Predicate;

import static com.github.auties00.parley.it.Loopback.connect;
import static com.github.auties00.parley.it.Loopback.peer;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.audioWriter;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The times and identities statistics report on a live loopback call: packet times read on the connection's clock,
/// the ICE generation of local candidates, and the playout estimate RTCP sender reports make possible.
@DisplayName("statistics timing")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class StatsTimingTest {
    /// {@return the first report of `peer` that `condition` accepts, or the last one after the timeout}
    private static StatsReport awaitStats(Loopback.Peer peer, Predicate<StatsReport> condition)
            throws InterruptedException {
        var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
        var report = peer.pc.getStats();
        while (!condition.test(report) && System.nanoTime() < deadline) {
            Thread.sleep(20);
            report = peer.pc.getStats();
        }
        return report;
    }

    /// Fails unless `instant` is within a few seconds of `now`.
    private static void assertNear(Instant now, Optional<Instant> instant, String what) {
        assertTrue(instant.isPresent(), what + " is absent");
        var distance = Duration.between(instant.get(), now).abs();
        assertTrue(distance.compareTo(Duration.ofSeconds(10)) < 0, what + " is " + instant.get() + ", now " + now);
    }

    @Test
    @DisplayName("converts packet times read on a custom connection clock to wall-clock instants")
    void customClock() throws Exception {
        // ten days ahead of System.nanoTime(), so a conversion against the wrong clock is days off
        var offset = Duration.ofDays(10).toNanos();
        try (var a = peer(builder -> builder.clock(() -> System.nanoTime() + offset));
             var b = peer(builder -> builder.clock(() -> System.nanoTime() + offset))) {
            var mic = LocalTrack.audio("mic");
            a.pc.addTrack(mic, "s");
            connect(a, b);
            try (var _ = audioWriter(mic)) {
                var report = awaitStats(b, stats -> stats.all(InboundRtpStreamStats.class).stream()
                        .anyMatch(inbound -> inbound.packetsReceived() >= 20));
                var now = Instant.now();
                var inbound = report.all(InboundRtpStreamStats.class).getFirst();
                assertNear(now, inbound.lastPacketReceivedTimestamp(), "inbound-rtp lastPacketReceivedTimestamp");
                var selected = report.all(TransportStats.class).getFirst().selectedCandidatePairId().orElseThrow();
                var pair = report.get(selected, IceCandidatePairStats.class).orElseThrow();
                assertNear(now, pair.lastPacketReceivedTimestamp(), "candidate-pair lastPacketReceivedTimestamp");
                assertNear(now, pair.lastPacketSentTimestamp(), "candidate-pair lastPacketSentTimestamp");
            }
        }
    }

    @Test
    @DisplayName("reports the username fragment of the local description on every local candidate")
    void localUsernameFragment() throws Exception {
        try (var a = peer(); var b = peer()) {
            a.pc.createDataChannel("chat");
            connect(a, b);
            var ufrag = a.pc.localDescription().orElseThrow().sdp().lines()
                    .filter(line -> line.startsWith("a=ice-ufrag:")).findFirst().orElseThrow()
                    .substring("a=ice-ufrag:".length());
            var locals = a.pc.getStats().all(IceCandidateStats.class).stream()
                    .filter(candidate -> !candidate.remote()).toList();
            assertFalse(locals.isEmpty());
            for (var candidate : locals) {
                assertEquals(Optional.of(ufrag), candidate.usernameFragment(), candidate.toString());
            }
        }
    }

    @Test
    @DisplayName("stamps an RTCP sender report with its arrival however long the report takes to build, never before"
            + " the sender sent it")
    void reportArrivalPairedWithClock() throws Exception {
        // the connection clock sleeps when the reading thread is the one in getStats, so a report that reads the clock
        // apart from its wall-clock time converts every stamp against a moment 200 ms off
        var slowed = new AtomicReference<Thread>();
        MonotonicClock clock = () -> {
            if (Thread.currentThread() == slowed.get()) {
                try {
                    Thread.sleep(200);
                } catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                }
            }
            return System.nanoTime();
        };
        try (var a = peer(); var b = peer(builder -> builder.clock(clock))) {
            var mic = LocalTrack.audio("mic");
            a.pc.addTrack(mic, "s");
            connect(a, b);
            try (var _ = audioWriter(mic)) {
                var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
                var checked = 0;
                while (checked < 3 && System.nanoTime() < deadline) {
                    StatsReport report;
                    slowed.set(Thread.currentThread());
                    try {
                        report = b.pc.getStats();
                    } finally {
                        slowed.set(null);
                    }
                    for (var remote : report.all(RemoteOutboundRtpStreamStats.class)) {
                        // the peer stamps its sender report when it sends it, before it arrives here; 5 ms allows
                        // for the NTP rounding of the two clocks
                        assertFalse(remote.remoteTimestamp().isAfter(remote.timestamp().plusMillis(5)),
                                "sent at " + remote.remoteTimestamp() + ", arrived at " + remote.timestamp());
                        checked++;
                    }
                    Thread.sleep(300);
                }
                assertTrue(checked >= 3, "no sender report arrived within " + Loopback.TIMEOUT);
            }
        }
    }

    @Test
    @DisplayName("keeps the timestamp of a remote-inbound-rtp and remote-outbound-rtp object until a new RTCP report"
            + " replaces it")
    void remoteTimestampsStable() throws Exception {
        // a connection clock 1% faster than the wall clock, so a report converted against the pair each getStats call
        // reads moves by 3 ms between two calls 300 ms apart
        var start = System.nanoTime();
        MonotonicClock fast = () -> {
            var elapsed = System.nanoTime() - start;
            return start + elapsed + elapsed / 100;
        };
        try (var a = peer(builder -> builder.clock(fast)); var b = peer(builder -> builder.clock(fast))) {
            var mic = LocalTrack.audio("mic");
            a.pc.addTrack(mic, "s");
            connect(a, b);
            try (var _ = audioWriter(mic)) {
                awaitStats(a, stats -> !stats.all(RemoteInboundRtpStreamStats.class).isEmpty());
                awaitStats(b, stats -> !stats.all(RemoteOutboundRtpStreamStats.class).isEmpty());
                var unchangedInbound = 0;
                var unchangedOutbound = 0;
                var previousInbound = a.pc.getStats().all(RemoteInboundRtpStreamStats.class).getFirst();
                var previousOutbound = b.pc.getStats().all(RemoteOutboundRtpStreamStats.class).getFirst();
                var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
                while ((unchangedInbound < 3 || unchangedOutbound < 3) && System.nanoTime() < deadline) {
                    Thread.sleep(300);
                    var inbound = a.pc.getStats().all(RemoteInboundRtpStreamStats.class).getFirst();
                    var outbound = b.pc.getStats().all(RemoteOutboundRtpStreamStats.class).getFirst();
                    // the counters of a receiver report change with every report, since media flows throughout
                    if (inbound.packetsReceived() == previousInbound.packetsReceived()
                            && inbound.roundTripTimeMeasurements() == previousInbound.roundTripTimeMeasurements()) {
                        assertEquals(previousInbound.timestamp(), inbound.timestamp(), "remote-inbound-rtp");
                        unchangedInbound++;
                    }
                    if (outbound.reportsSent() == previousOutbound.reportsSent()) {
                        assertEquals(previousOutbound.timestamp(), outbound.timestamp(), "remote-outbound-rtp");
                        unchangedOutbound++;
                    }
                    previousInbound = inbound;
                    previousOutbound = outbound;
                }
                assertTrue(unchangedInbound >= 3 && unchangedOutbound >= 3,
                        "unchanged reports: " + unchangedInbound + " inbound, " + unchangedOutbound + " outbound");
            }
        }
    }

    @Test
    @DisplayName("never reports a packet time after the report's own timestamp, also for packets arriving while it is"
            + " built")
    void packetTimesNotAfterReport() throws Exception {
        try (var a = peer(); var b = peer()) {
            var mic = LocalTrack.audio("mic");
            a.pc.addTrack(mic, "s");
            connect(a, b);
            try (var _ = audioWriter(mic)) {
                awaitStats(b, stats -> stats.all(InboundRtpStreamStats.class).stream()
                        .anyMatch(inbound -> inbound.packetsReceived() >= 5));
                // packets arrive every 20 ms while reports are built back to back for two seconds, so many of them
                // land after the report read its clocks
                var end = System.nanoTime() + Duration.ofSeconds(2).toNanos();
                var reports = 0;
                while (System.nanoTime() < end) {
                    var report = b.pc.getStats();
                    reports++;
                    for (var inbound : report.all(InboundRtpStreamStats.class)) {
                        inbound.lastPacketReceivedTimestamp().ifPresent(last -> assertFalse(
                                last.isAfter(inbound.timestamp()), "inbound-rtp: " + last + " after "
                                        + inbound.timestamp()));
                    }
                    for (var pair : report.all(IceCandidatePairStats.class)) {
                        pair.lastPacketReceivedTimestamp().ifPresent(last -> assertFalse(
                                last.isAfter(pair.timestamp()), "pair received: " + last + " after "
                                        + pair.timestamp()));
                        pair.lastPacketSentTimestamp().ifPresent(last -> assertFalse(
                                last.isAfter(pair.timestamp()), "pair sent: " + last + " after " + pair.timestamp()));
                    }
                }
                assertTrue(reports > 10, "only " + reports + " reports");
            }
        }
    }

    /// Fails if an object of `report` is stamped after the report's own peer-connection timestamp.
    private static void assertNoneAfterReport(StatsReport report) {
        var time = report.all(PeerConnectionStats.class).getFirst().timestamp();
        for (RtcStats stats : report) {
            assertFalse(stats.timestamp().isAfter(time), stats.type() + " " + stats.id() + " at " + stats.timestamp()
                    + ", after the report at " + time);
        }
    }

    @Test
    @DisplayName("stamps every object of a report on one base, remote RTCP objects included, when the connection"
            + " clock moves away from the wall clock")
    void remoteTimestampsShareReportBase() throws Exception {
        // the connection clock jumps 2 s ahead once connected, as the wall clock would fall behind it after a 2 s
        // backward step: a remote object converted on another base than the report's lands 2 s after it
        var skew = new AtomicLong();
        MonotonicClock clock = () -> System.nanoTime() + skew.get();
        try (var a = peer(builder -> builder.clock(clock)); var b = peer(builder -> builder.clock(clock))) {
            var mic = LocalTrack.audio("mic");
            a.pc.addTrack(mic, "s");
            connect(a, b);
            try (var _ = audioWriter(mic)) {
                awaitStats(a, stats -> !stats.all(RemoteInboundRtpStreamStats.class).isEmpty());
                awaitStats(b, stats -> !stats.all(RemoteOutboundRtpStreamStats.class).isEmpty());
                skew.set(Duration.ofSeconds(2).toNanos());
                // the reports counted before the jump arrived before it; the next ones arrive after it
                var receiverReports = a.pc.getStats().all(RemoteInboundRtpStreamStats.class).getFirst()
                        .roundTripTimeMeasurements();
                var senderReports = b.pc.getStats().all(RemoteOutboundRtpStreamStats.class).getFirst().reportsSent();
                var inbound = awaitStats(a, stats -> stats.all(RemoteInboundRtpStreamStats.class).stream()
                        .anyMatch(remote -> remote.roundTripTimeMeasurements() > receiverReports));
                var outbound = awaitStats(b, stats -> stats.all(RemoteOutboundRtpStreamStats.class).stream()
                        .anyMatch(remote -> remote.reportsSent() > senderReports));
                assertTrue(inbound.all(RemoteInboundRtpStreamStats.class).stream()
                        .anyMatch(remote -> remote.roundTripTimeMeasurements() > receiverReports), "no receiver report");
                assertTrue(outbound.all(RemoteOutboundRtpStreamStats.class).stream()
                        .anyMatch(remote -> remote.reportsSent() > senderReports), "no sender report");
                assertNoneAfterReport(inbound);
                assertNoneAfterReport(outbound);
                for (var index = 0; index < 20; index++) {
                    assertNoneAfterReport(a.pc.getStats());
                    assertNoneAfterReport(b.pc.getStats());
                    Thread.sleep(50);
                }
            }
        }
    }

    @Test
    @DisplayName("stamps the statistics a closed connection keeps on the base of the reports made after the close")
    void closedTransportsShareReportBase() throws Exception {
        // a connection clock 20% slower than the wall clock, so a stamp read from the wall clock at the close lands
        // after a report converted through the connection's anchor
        var start = System.nanoTime();
        MonotonicClock slow = () -> start + (System.nanoTime() - start) * 4 / 5;
        try (var a = peer(builder -> builder.clock(slow)); var b = peer()) {
            a.pc.createDataChannel("chat");
            connect(a, b);
            Thread.sleep(500);
            a.pc.close();
            var report = a.pc.getStats();
            assertFalse(report.all(TransportStats.class).isEmpty(), "no transport kept after the close");
            assertNoneAfterReport(report);
        }
    }

    @Test
    @DisplayName("estimates the playout time of received audio once the sender's RTCP sender reports arrive")
    void estimatedPlayout() throws Exception {
        try (var a = peer(); var b = peer()) {
            var mic = LocalTrack.audio("mic");
            a.pc.addTrack(mic, "s");
            connect(a, b);
            var remote = b.await(PeerConnectionEvent.Track.class, event -> event.receiver().track().kind()
                    == MediaKind.AUDIO).receiver().track();
            try (var _ = audioWriter(mic); var frames = remote.frames()) {
                var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
                Optional<Instant> estimate = Optional.empty();
                while (estimate.isEmpty() && System.nanoTime() < deadline) {
                    frames.next(Duration.ofMillis(50));
                    estimate = b.pc.getStats().all(InboundRtpStreamStats.class).stream()
                            .map(InboundRtpStreamStats::estimatedPlayoutTimestamp).flatMap(Optional::stream)
                            .findFirst();
                }
                assertTrue(estimate.isPresent(), "no estimatedPlayoutTimestamp within " + Loopback.TIMEOUT);
                assertNear(Instant.now(), estimate, "estimatedPlayoutTimestamp");
            }
        }
    }
}
