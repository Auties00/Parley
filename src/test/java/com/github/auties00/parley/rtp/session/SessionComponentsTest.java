package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import com.github.auties00.parley.rtp.extension.Mid;
import com.github.auties00.parley.rtp.extension.RepairedRtpStreamId;
import com.github.auties00.parley.rtp.extension.RtpStreamId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.SplittableRandom;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the session's building blocks in isolation: RFC 3550 reception statistics and RTCP interval math, the NACK
/// tracker, the BUNDLE demultiplexer and the SFU stream rewriter.
@DisplayName("RTP session components")
class SessionComponentsTest {
    static final HeaderExtensionMap EXTENSIONS = HeaderExtensionMap.of(Map.of(1, HeaderExtensionUris.MID,
            2, HeaderExtensionUris.RTP_STREAM_ID, 3, HeaderExtensionUris.REPAIRED_RTP_STREAM_ID));

    static RtpPacket packet(long ssrc, int payloadType, int sequence, long timestamp, Optional<String> mid,
                            Optional<String> rid, Optional<String> repairedRid) throws RtpFormatException {
        var writer = RtpPacketWriter.into(ByteBuffer.allocate(128)).ssrc(ssrc).payloadType(payloadType)
                .sequence(sequence).timestamp(timestamp).payload(ByteBuffer.wrap(new byte[]{1}));
        mid.ifPresent(value -> writer.extension(1, new Mid(value).encode()));
        rid.ifPresent(value -> writer.extension(2, new RtpStreamId(value).encode()));
        repairedRid.ifPresent(value -> writer.extension(3, new RepairedRtpStreamId(value).encode()));
        return RtpPacket.parse(writer.finish());
    }

    @Nested
    @DisplayName("reception statistics (RFC 3550 appendix A)")
    class Statistics {
        @Test
        @DisplayName("counts loss and computes the fraction lost per interval")
        void loss() {
            var statistics = new ReceptionStatistics();
            for (var sequence = 0; sequence < 10; sequence++) {
                if (sequence != 3 && sequence != 7) {
                    statistics.update(sequence, 0, 0, 90_000);
                }
            }
            var report = statistics.report(5, 0, 0, 0);
            assertEquals(2, report.cumulativeLost());
            assertEquals(2 * 256 / 10, report.fractionLost());
            assertEquals(9, report.extendedHighestSequence());
            statistics.update(10, 0, 0, 90_000);
            assertEquals(0, statistics.report(5, 0, 0, 0).fractionLost());
        }

        @Test
        @DisplayName("extends the highest sequence number across wraps")
        void cycles() {
            var statistics = new ReceptionStatistics();
            for (var i = 0; i < 20; i++) {
                statistics.update((65530 + i) & 0xFFFF, 0, 0, 8000);
            }
            assertEquals(65536 + 13, statistics.extendedHighestSequence());
            assertEquals(0, statistics.cumulativeLost());
        }

        @Test
        @DisplayName("treats a large jump as a restart only when it repeats")
        void restart() {
            var statistics = new ReceptionStatistics();
            statistics.update(100, 0, 0, 8000);
            statistics.update(101, 0, 0, 8000);
            assertTrue(!statistics.update(30_000, 0, 0, 8000));
            assertTrue(statistics.update(30_001, 0, 0, 8000));
            assertEquals(30_001, statistics.extendedHighestSequence());
            assertEquals(1, statistics.received());
        }

        @Test
        @DisplayName("keeps the total received and lost counts across a restart of the sequence")
        void totalsAcrossRestart() {
            var statistics = new ReceptionStatistics();
            for (var sequence = 100; sequence < 110; sequence++) {
                if (sequence != 103 && sequence != 107) {
                    statistics.update(sequence, 0, 0, 8000);
                }
            }
            assertEquals(8, statistics.totalReceived());
            assertEquals(2, statistics.totalLost());
            assertTrue(!statistics.update(30_000, 0, 0, 8000));
            assertTrue(statistics.update(30_001, 0, 0, 8000));
            statistics.update(30_003, 0, 0, 8000);
            assertEquals(2, statistics.received(), "the receiver-report window restarts");
            assertEquals(1, statistics.cumulativeLost());
            assertEquals(10, statistics.totalReceived());
            assertEquals(3, statistics.totalLost());
        }

        @Test
        @DisplayName("follows the A.8 jitter estimator")
        void jitter() {
            var statistics = new ReceptionStatistics();
            var arrival = 0L;
            for (var i = 0; i < 10; i++) {
                statistics.update(i, 160L * i, arrival, 8000);
                arrival += 20_000_000L;
            }
            assertEquals(0, statistics.jitter());
            statistics.update(10, 1600, arrival + 10_000_000L, 8000);
            assertEquals(5, statistics.jitter());
            statistics.update(11, 1760, arrival + 20_000_000L, 8000);
            assertEquals(9, statistics.jitter());
        }
    }

    @Nested
    @DisplayName("RTCP interval (RFC 3550 section 6.3)")
    class Interval {
        /// {@return a scheduler of `config` started at time 0 with a 100-byte average compound packet}
        private static RtcpScheduler newScheduler(RtcpConfig config) {
            // seed: the scheduler's own interval jitter, not input
            return new RtcpScheduler(config, new SplittableRandom(1), 0, 100);
        }

        @Test
        @DisplayName("computes the deterministic interval with the sender share")
        void deterministic() {
            assertEquals(1.0, RtcpScheduler.deterministicInterval(2, 1, 12_500, true, 100, 1.0), 1e-9);
            assertEquals(990 * 100 / (0.75 * 12_500),
                    RtcpScheduler.deterministicInterval(1000, 10, 12_500, false, 100, 1.0), 1e-9);
            assertEquals(10 * 100 / (0.25 * 12_500),
                    RtcpScheduler.deterministicInterval(1000, 10, 12_500, true, 100, 0.01), 1e-9);
        }

        @Test
        @DisplayName("randomizes between 0.5 and 1.5 times the interval over e - 3/2")
        void randomized() {
            var config = new RtcpConfig(true, false, false, Duration.ofSeconds(5), Duration.ZERO, 2_000_000);
            var scheduler = newScheduler(config);
            scheduler.onRegular(0, 100, true, 2, 1, true);
            for (var i = 0; i < 1000; i++) {
                var interval = scheduler.interval(2, 1, true) / 1e9;
                assertTrue(interval >= 0.5 * 5 / RtcpScheduler.COMPENSATION - 1e-9);
                assertTrue(interval <= 1.5 * 5 / RtcpScheduler.COMPENSATION + 1e-9);
            }
        }

        @Test
        @DisplayName("allows one early packet per regular interval under AVPF only")
        void early() {
            var avpf = newScheduler(new RtcpConfig(true, false, false, Duration.ofSeconds(1), Duration.ZERO,
                    2_000_000));
            assertTrue(avpf.tryEarly(0, 2, 1, true));
            assertTrue(!avpf.tryEarly(1, 2, 1, true));
            avpf.onRegular(2_000_000_000L, 100, true, 2, 1, true);
            assertTrue(avpf.tryEarly(2_000_000_001L, 2, 1, true));
            var plain = newScheduler(RtcpConfig.rfc3550(2_000_000));
            assertTrue(!plain.tryEarly(0, 2, 1, true));
        }

        @Test
        @DisplayName("suppresses regular reports closer than trr-int")
        void trrInt() {
            var scheduler = newScheduler(new RtcpConfig(true, false, false, Duration.ofSeconds(1),
                    Duration.ofSeconds(5), 2_000_000));
            scheduler.onRegular(0, 100, true, 2, 1, true);
            assertTrue(!scheduler.trrAllows(1_000_000_000L));
            assertTrue(scheduler.trrAllows(5_000_000_000L));
        }

        @Test
        @DisplayName("averages the size of received compound packets too (section 6.3.3)")
        void receivedSize() {
            var scheduler = newScheduler(RtcpConfig.rfc3550(64_000));
            scheduler.onReceived(1_000);
            assertEquals(1028 / 16.0 + 128 * 15 / 16.0, scheduler.averageSize(), 1e-9);
        }

        @Test
        @DisplayName("takes bytes a regular report did not send out of the average as if it had been recorded without "
                + "them, through the sizes recorded since, and leaves an older report's alone")
        void unsentRegularBytes() {
            var corrected = newScheduler(RtcpConfig.rfc3550(64_000));
            var reference = newScheduler(RtcpConfig.rfc3550(64_000));
            corrected.onRegular(0, 300, true, 2, 0, false);
            reference.onRegular(0, 260, true, 2, 0, false);
            var mark = corrected.regularMark();
            corrected.onReceived(500);
            reference.onReceived(500);
            corrected.onFeedbackSent(80);
            reference.onFeedbackSent(80);
            corrected.onRegularUnsent(mark, 40);
            assertEquals(reference.averageSize(), corrected.averageSize(), 1e-9);
            corrected.onRegular(5_000_000_000L, 200, true, 2, 0, false);
            reference.onRegular(5_000_000_000L, 200, true, 2, 0, false);
            corrected.onRegularUnsent(mark, 40);
            assertEquals(reference.averageSize(), corrected.averageSize(), 1e-9);
        }

        @Test
        @DisplayName("holds back an expired report until the interval recomputed for the members passed (6.3.6)")
        void reconsideration() {
            var config = RtcpConfig.rfc3550(64_000);
            var scheduler = newScheduler(config);
            scheduler.onRegular(0, 100, true, 2, 0, false);
            var expiry = scheduler.nextRegularNanos();
            assertFalse(scheduler.reconsider(expiry, 200, 0, false));
            assertTrue(scheduler.nextRegularNanos() > expiry);
            assertTrue(scheduler.reconsider(60_000_000_000L, 2, 0, false));
        }

        @Test
        @DisplayName("pulls the pending report in when members leave (reverse reconsideration, 6.3.4)")
        void reverse() {
            var scheduler = newScheduler(RtcpConfig.rfc3550(64_000));
            scheduler.onRegular(0, 100, true, 100, 0, false);
            var pending = scheduler.nextRegularNanos();
            assertTrue(scheduler.onMembership(1_000_000_000L, 10));
            assertEquals(1_000_000_000L + (long) (0.1 * (pending - 1_000_000_000L)), scheduler.nextRegularNanos(),
                    1);
            assertFalse(scheduler.onMembership(1_000_000_000L, 10));
            assertFalse(scheduler.onMembership(1_000_000_000L, 20));
        }
    }

    @Nested
    @DisplayName("NACK tracker")
    class Nacks {
        @Test
        @DisplayName("NACKs a gap at once and again after a round trip, then gives up without asking for a key frame")
        void retries() {
            var tracker = new NackTracker(NackPolicy.DEFAULT.withMaxRetries(2));
            tracker.onPacket(10, false, 0L);
            tracker.onPacket(13, false, 0L);
            assertEquals(List.of(11L, 12L), due(tracker, 0, 50_000_000L));
            assertTrue(due(tracker, 10_000_000L, 50_000_000L).isEmpty());
            tracker.onPacket(11, true, 0L);
            assertEquals(List.of(12L), due(tracker, 60_000_000L, 50_000_000L));
            assertTrue(due(tracker, 120_000_000L, 50_000_000L).isEmpty());
            assertFalse(tracker.takeKeyFrameNeeded());
            assertEquals(0, tracker.missingCount());
        }

        @Test
        @DisplayName("asks for a key frame instead of tracking a huge gap")
        void hugeGap() {
            var tracker = new NackTracker(NackPolicy.DEFAULT.withMaxRetries(10));
            tracker.onPacket(0, false, 0L);
            // NackPolicy: the default list holds 1,000 missing packets
            tracker.onPacket(1000 + 5, false, 0L);
            assertEquals(0, tracker.missingCount());
            assertTrue(tracker.takeKeyFrameNeeded());
        }

        @Test
        @DisplayName("never NACKs a packet recovered ahead of the media stream, as RED redundancy that overtook it")
        void recoveredAhead() {
            var tracker = new NackTracker(NackPolicy.DEFAULT.withMaxRetries(10));
            tracker.onPacket(10, false, 0L);
            // The RED packet of 13 arrives first and carries 12 as its redundant block
            tracker.onPacket(12, true, 0L);
            tracker.onPacket(13, false, 0L);
            assertEquals(List.of(11L), due(tracker, 0, 50_000_000L));
            tracker.onPacket(11, false, 0L);
            assertEquals(0, tracker.missingCount());
            // Once the media stream passed it, a recovered packet is forgotten: a later gap is tracked in full
            tracker.onPacket(16, false, 0L);
            assertEquals(List.of(14L, 15L), due(tracker, 100_000_000L, 50_000_000L));
            assertFalse(tracker.takeKeyFrameNeeded());
        }

        @Test
        @DisplayName("remembers a bounded number of packets recovered ahead")
        void recoveredAheadBounded() {
            var tracker = new NackTracker(NackPolicy.DEFAULT.withMaxRetries(10));
            tracker.onPacket(0, false, 0L);
            for (var sequence = 2; sequence < 5_000; sequence++) {
                tracker.onPacket(sequence, true, 0L);
            }
            // NackPolicy's default list size, 1,000
            tracker.onPacket(1000, false, 0L);
            assertEquals(List.of(1L), due(tracker, 0, 50_000_000L));
        }

        /// {@return the bytes the current thread allocates per call of `step`, over `steps` calls after as many to warm
        /// up}
        private static long allocatedPerStep(java.util.function.IntConsumer step, int steps) {
            var threads = (com.sun.management.ThreadMXBean) java.lang.management.ManagementFactory.getThreadMXBean();
            for (var index = 0; index < steps; index++) {
                step.accept(index);
            }
            var before = threads.getCurrentThreadAllocatedBytes();
            for (var index = steps; index < 2 * steps; index++) {
                step.accept(index);
            }
            return (threads.getCurrentThreadAllocatedBytes() - before) / steps;
        }

        @Test
        @DisplayName("compacts its full list in place under sustained loss, allocating nothing per missing packet")
        void compactsInPlace() {
            var tracker = new NackTracker(NackPolicy.DEFAULT.withMaxRetries(10));
            tracker.onPacket(0, false, 0L);
            // 590 packets stay missing; each step loses one more and recovers the one lost 400 steps before, which
            // leaves a hole in the middle of a list of about 990 that the next append past 1,024 slots compacts
            tracker.onPacket(591, false, 0L);
            var highest = 591L;
            var perStep = allocatedPerStep(step -> {
                tracker.onPacket(highest + 2L * step + 2, false, 0L);
                if (step >= 400) {
                    tracker.onPacket(highest + 2L * (step - 400) + 1, true, 0L);
                }
            }, 2_000);
            assertEquals(990, tracker.missingCount());
            // Copying the list into three new arrays at each compaction allocated about 600 bytes per step
            assertTrue(perStep < 16, perStep + " bytes per step");
        }

        @Test
        @DisplayName("checks a gap against the packets recovered ahead without boxing")
        void recoveredAheadAllocation() {
            var tracker = new NackTracker(NackPolicy.DEFAULT.withMaxRetries(10));
            tracker.onPacket(1_000, false, 0L);
            var perStep = allocatedPerStep(step -> {
                var base = 1_000L + 3L * step;
                // RED redundancy brings base + 2 ahead of the media stream, which skips base + 1 and base + 2
                tracker.onPacket(base + 2, true, 0L);
                tracker.onPacket(base + 3, false, 0L);
                tracker.onPacket(base + 1, true, 0L);
            }, 20_000);
            assertEquals(0, tracker.missingCount());
            assertTrue(perStep < 16, perStep + " bytes per step");
        }

        @Test
        @DisplayName("forgets the packets before a key frame the receiver already has")
        void clearUpTo() {
            var tracker = new NackTracker(NackPolicy.DEFAULT.withMaxRetries(10));
            tracker.onPacket(10, false, 0L);
            tracker.onPacket(20, false, 0L);
            assertEquals(9, tracker.missingCount());
            tracker.clearUpTo(15);
            assertEquals(List.of(15L, 16L, 17L, 18L, 19L), due(tracker, 0, 50_000_000L));
            tracker.clearUpTo(21);
            assertEquals(0, tracker.missingCount());
            assertEquals(Long.MAX_VALUE, tracker.nextDeadline(50_000_000L));
            assertFalse(tracker.takeKeyFrameNeeded());
        }

        @Test
        @DisplayName("stops asking for a packet more than 10,000 sequence numbers behind the newest")
        void packetAge() {
            var tracker = new NackTracker(NackPolicy.DEFAULT.withMaxRetries(10));
            tracker.onPacket(0, false, 0L);
            tracker.onPacket(5, false, 0L);
            for (var sequence = 6L; sequence < 2 + 10_000L; sequence++) {
                tracker.onPacket(sequence, false, 0L);
            }
            assertEquals(4, tracker.missingCount(), "packet 1 is 10,000 behind");
            tracker.onPacket(2 + 10_000L, false, 0L);
            assertEquals(3, tracker.missingCount(), "packet 1 is 10,001 behind");
            tracker.onPacket(10 + 10_000L, false, 0L);
            var expected = new ArrayList<Long>();
            for (var sequence = 3L; sequence < 10; sequence++) {
                expected.add(sequence + 10_000L);
            }
            assertEquals(expected, due(tracker, 0, 50_000_000L), "the new gap is tracked, the old packets dropped");
            assertFalse(tracker.takeKeyFrameNeeded());
        }

        @Test
        @DisplayName("answers as a sorted map of the missing packets would, over random arrivals, losses and retries")
        void matchesMapModel() {
            var random = FuzzInputs.random(7);
            for (var round = 0; round < FuzzInputs.iterations(200); round++) {
                var retries = 1 + random.nextInt(4);
                var tracker = new NackTracker(NackPolicy.DEFAULT.withMaxRetries(retries));
                var model = new NackModel(retries);
                var next = 1_000L;
                var now = 0L;
                var lost = new ArrayList<Long>();
                // Some rounds start reordered: the numbers skipped below the first packet arrive late or never
                for (var skipped = random.nextInt(4); skipped > 0; skipped--) {
                    lost.add(next++);
                }
                for (var step = 0; step < 400; step++) {
                    now += random.nextLong(1, 40_000_000L);
                    var choice = random.nextInt(10);
                    long sequence;
                    boolean recovered;
                    if (choice < 2 && !lost.isEmpty()) {
                        sequence = lost.remove(random.nextInt(lost.size()));
                        recovered = random.nextBoolean();
                    } else {
                        var gap = choice == 9 ? random.nextInt(1, 40) : choice == 8 ? 1 : 0;
                        for (var missing = 0; missing < gap; missing++) {
                            lost.add(next++);
                        }
                        sequence = next++;
                        recovered = false;
                    }
                    assertEquals(model.onPacket(sequence, recovered), tracker.onPacket(sequence, recovered, 0L));
                    if (random.nextInt(3) == 0) {
                        var rtt = random.nextBoolean() ? -1 : random.nextLong(1, 200_000_000L);
                        assertEquals(wire(model.due(now, rtt)), due(tracker, now, rtt));
                        assertEquals(model.takeKeyFrameNeeded(), tracker.takeKeyFrameNeeded());
                    }
                    if (random.nextInt(50) == 0) {
                        var to = next - random.nextInt(60);
                        model.clearUpTo(to);
                        tracker.clearUpTo(to);
                    }
                    assertEquals(model.missingCount(), tracker.missingCount());
                    assertEquals(model.missingCount() == 0, tracker.nextDeadline(50_000_000L) == Long.MAX_VALUE);
                }
            }
        }
    }

    @Nested
    @DisplayName("BUNDLE demultiplexer (RFC 8843 section 9.2)")
    class Demux {
        private RtpDemuxer<String> demuxer() {
            return RtpDemuxer.create(EXTENSIONS, List.of(
                    new RtpDemuxer.Route<>("audio", Optional.of("a"), Optional.empty(), Set.of(100L), Set.of(111)),
                    new RtpDemuxer.Route<>("high", Optional.of("v"), Optional.of("h"), Set.of(), Set.of(96, 97)),
                    new RtpDemuxer.Route<>("low", Optional.of("v"), Optional.of("l"), Set.of(), Set.of(96, 97))));
        }

        private static String target(RtpDemuxer.Result<String> result) {
            return assertInstanceOf(RtpDemuxer.Result.Matched.class, result).target().toString();
        }

        @Test
        @DisplayName("routes by MID and RID, then by the SSRC binding it learned")
        void midAndRid() throws RtpFormatException {
            var demuxer = demuxer();
            assertEquals("high", target(demuxer.route(packet(1, 96, 0, 0, Optional.of("v"), Optional.of("h"),
                    Optional.empty()))));
            assertEquals("low", target(demuxer.route(packet(2, 96, 0, 0, Optional.of("v"), Optional.of("l"),
                    Optional.empty()))));
            assertEquals("high", target(demuxer.route(packet(1, 96, 1, 0, Optional.empty(), Optional.empty(),
                    Optional.empty()))));
            assertEquals("low", target(demuxer.route(packet(3, 97, 0, 0, Optional.of("v"), Optional.empty(),
                    Optional.of("l")))));
            assertEquals("low", target(demuxer.route(packet(3, 97, 1, 0, Optional.empty(), Optional.empty(),
                    Optional.empty()))));
        }

        @Test
        @DisplayName("routes by signaled SSRC and by a payload type unique to one route")
        void ssrcAndPayloadType() throws RtpFormatException {
            var demuxer = demuxer();
            assertEquals("audio", target(demuxer.route(packet(100, 0, 0, 0, Optional.empty(), Optional.empty(),
                    Optional.empty()))));
            assertEquals("audio", target(demuxer.route(packet(55, 111, 0, 0, Optional.empty(), Optional.empty(),
                    Optional.empty()))));
            var unmatched = assertInstanceOf(RtpDemuxer.Result.Unmatched.class, demuxer.route(packet(56, 96, 0, 0,
                    Optional.empty(), Optional.empty(), Optional.empty())));
            assertEquals(56, unmatched.stream().ssrc());
        }

        @Test
        @DisplayName("binds an unbound, unsignaled SSRC to the route its SDES MID and RID items name")
        void sdesItems() throws RtpFormatException {
            var demuxer = demuxer();
            assertFalse(demuxer.bindDescribed(7, Optional.of("x"), Optional.empty()), "no route has the MID");
            assertFalse(demuxer.bindDescribed(7, Optional.of("v"), Optional.empty()), "two routes share the MID");
            assertFalse(demuxer.bindDescribed(7, Optional.of("v"), Optional.of("x")), "no route has the RID");
            assertFalse(demuxer.bindDescribed(7, Optional.empty(), Optional.empty()));
            assertFalse(demuxer.bindDescribed(100, Optional.of("v"), Optional.of("h")), "the SSRC is signaled");
            assertTrue(demuxer.bindDescribed(7, Optional.of("v"), Optional.of("l")));
            assertEquals(Optional.of("low"), demuxer.boundTarget(7));
            assertFalse(demuxer.bindDescribed(7, Optional.of("v"), Optional.of("h")), "the SSRC is bound");
            assertEquals("low", target(demuxer.route(packet(7, 96, 0, 0, Optional.empty(), Optional.empty(),
                    Optional.empty()))));
            assertTrue(demuxer.bindDescribed(8, Optional.empty(), Optional.of("h")));
            assertTrue(demuxer.bindDescribed(9, Optional.of("a"), Optional.empty()));
            assertEquals(Optional.of("high"), demuxer.boundTarget(8));
            assertEquals(Optional.of("audio"), demuxer.boundTarget(9));
            assertEquals("high", target(demuxer.route(packet(7, 96, 1, 0, Optional.of("v"), Optional.of("h"),
                    Optional.empty()))), "a packet's own identifiers still prevail");
        }

        @Test
        @DisplayName("treats the MID as authoritative and rebinds the SSRC")
        void midRebinds() throws RtpFormatException {
            var demuxer = demuxer();
            assertEquals("audio", target(demuxer.route(packet(100, 111, 0, 0, Optional.empty(), Optional.empty(),
                    Optional.empty()))));
            assertEquals("high", target(demuxer.route(packet(100, 96, 1, 0, Optional.of("v"), Optional.of("h"),
                    Optional.empty()))));
            assertEquals("high", demuxer.boundTarget(100).orElseThrow());
            var unknown = assertInstanceOf(RtpDemuxer.Result.Unmatched.class, demuxer.route(packet(100, 96, 2, 0,
                    Optional.of("x"), Optional.empty(), Optional.empty())));
            assertEquals(Optional.of("x"), unknown.stream().mid());
        }

        @Test
        @DisplayName("keeps bindings to targets that stay routed")
        void withRoutes() throws RtpFormatException {
            var demuxer = demuxer();
            demuxer.route(packet(9, 96, 0, 0, Optional.of("v"), Optional.of("h"), Optional.empty()));
            var next = demuxer.withRoutes(EXTENSIONS, List.of(
                    new RtpDemuxer.Route<>("high", Optional.of("v"), Optional.of("h"), Set.of(), Set.of(96))));
            assertEquals("high", next.boundTarget(9).orElseThrow());
        }
    }

    @Nested
    @DisplayName("SFU stream rewriter")
    class Rewriter {
        @Test
        @DisplayName("closes the numbers of packets dropped on purpose, keeping late packets in their own gaps")
        void dropCloses() throws RtpFormatException {
            var rewriter = RtpStreamRewriter.create(77, 90_000);
            var empty = Optional.<String>empty();
            assertFalse(rewriter.drop(packet(1, 96, 99, 0, empty, empty, empty)), "nothing forwarded yet");
            rewriter.switchTo(1);
            assertEquals(100, rewriter.map(packet(1, 96, 100, 0, empty, empty, empty), true, 0).orElseThrow()
                    .sequence());
            assertEquals(101, mapped(rewriter, 101));
            assertTrue(rewriter.drop(packet(1, 96, 102, 0, empty, empty, empty)));
            assertTrue(rewriter.drop(packet(1, 96, 103, 0, empty, empty, empty)));
            assertEquals(102, mapped(rewriter, 104));
            assertEquals(103, mapped(rewriter, 105));
            assertTrue(rewriter.drop(packet(1, 96, 106, 0, empty, empty, empty)));
            // 108 is dropped before 107, which arrives late and fills its own number
            assertTrue(rewriter.drop(packet(1, 96, 108, 0, empty, empty, empty)));
            assertEquals(104, mapped(rewriter, 107));
            assertEquals(105, mapped(rewriter, 109));
            assertFalse(rewriter.drop(packet(1, 96, 101, 0, empty, empty, empty)), "already forwarded");
            assertFalse(rewriter.drop(packet(2, 96, 110, 0, empty, empty, empty)), "another source");
            assertEquals(new RtpStreamRewriter.SourcePacket(1, 104), rewriter.sourceOf(102).orElseThrow());
            assertEquals(new RtpStreamRewriter.SourcePacket(1, 109), rewriter.sourceOf(105).orElseThrow());
            // A reservation between drops: the ULPFEC numbers stay, the drop after them closes
            assertEquals(106, mapped(rewriter, 110));
            assertEquals(107, rewriter.reserve(2));
            assertTrue(rewriter.drop(packet(1, 96, 111, 0, empty, empty, empty)));
            assertEquals(109, mapped(rewriter, 112));
        }

        @Test
        @DisplayName("keeps every forwarded number distinct and in source order under random drops and reordering")
        void dropModel() throws RtpFormatException {
            var random = FuzzInputs.random(5);
            var rewriter = RtpStreamRewriter.create(77, 90_000);
            rewriter.switchTo(1);
            var empty = Optional.<String>empty();
            rewriter.map(packet(1, 96, 60_000, 0, empty, empty, empty), true, 0).orElseThrow();
            var outputs = new java.util.TreeMap<Integer, Integer>();
            var dropped = new java.util.HashSet<Integer>();
            var source = 60_001;
            // Not scaled: the model keeps every packet, so a campaign varies the seed only
            var steps = 20_000;
            for (var step = 0; step < steps; step++) {
                // Packets arrive up to three places out of order; a third of them are dropped on purpose
                var order = new ArrayList<Integer>();
                for (var index = 0; index < 4; index++) {
                    order.add(source + index);
                }
                java.util.Collections.shuffle(order, random);
                for (var unwrapped : order) {
                    var packet = packet(1, 96, unwrapped & 0xFFFF, 0, empty, empty, empty);
                    if (random.nextInt(3) == 0 && rewriter.drop(packet)) {
                        dropped.add(unwrapped);
                    } else {
                        var output = rewriter.map(packet, false, 0);
                        output.ifPresent(mapping -> outputs.put(unwrapped, mapping.sequence()));
                    }
                }
                source += 4;
            }
            // Unwrapping the outputs in source order, every forwarded packet has its own number, the numbers rise
            // with the source, and only the drops that could not be closed leave gaps
            var previous = -1L;
            var lastOutput = -1;
            var unwrappedOutput = 0L;
            var gaps = 0L;
            for (var entry : outputs.entrySet()) {
                var output = entry.getValue();
                if (lastOutput >= 0) {
                    var step = (output - lastOutput) & 0xFFFF;
                    assertTrue(step >= 1 && step < 0x8000, "output " + output + " after " + lastOutput);
                    unwrappedOutput += step;
                    gaps += step - 1;
                }
                assertTrue(unwrappedOutput > previous);
                previous = unwrappedOutput;
                lastOutput = output;
            }
            var forwardedSpan = outputs.lastKey() - outputs.firstKey() + 1;
            var droppedInside = dropped.stream().filter(value -> value > outputs.firstKey()
                    && value < outputs.lastKey()).count();
            assertEquals(forwardedSpan - outputs.size() - droppedInside, gaps,
                    "the only gaps are the packets neither forwarded nor closed");
        }

        @Test
        @DisplayName("keeps sequence numbers and timestamps continuous across a layer switch")
        void switchLayers() throws RtpFormatException {
            var rewriter = RtpStreamRewriter.create(77, 90_000);
            rewriter.switchTo(1);
            var empty = Optional.<String>empty();
            var first = rewriter.rewrite(packet(1, 96, 100, 9000, empty, empty, empty), true, 0, 4).orElseThrow();
            var second = rewriter.rewrite(packet(1, 96, 101, 12_000, empty, empty, empty), false, 33_000_000L, 0)
                    .orElseThrow();
            assertEquals(100, RtpPacket.parse(first).sequence());
            assertEquals(77, RtpPacket.parse(second).ssrc());
            assertEquals(4, first.capacity() - first.limit());
            rewriter.switchTo(2);
            assertTrue(rewriter.rewrite(packet(2, 96, 5000, 500, empty, empty, empty), false, 40_000_000L, 0)
                    .isEmpty());
            assertTrue(rewriter.rewrite(packet(1, 96, 102, 15_000, empty, empty, empty), false, 66_000_000L, 0)
                    .isPresent());
            var switched = RtpPacket.parse(rewriter.rewrite(packet(2, 96, 5001, 800, empty, empty, empty), true,
                    99_000_000L, 0).orElseThrow());
            assertEquals(103, switched.sequence());
            assertEquals(15_000 + 33 * 90, switched.timestamp());
            assertTrue(rewriter.rewrite(packet(1, 96, 103, 18_000, empty, empty, empty), false, 100_000_000L, 0)
                    .isEmpty());
            assertTrue(rewriter.rewrite(packet(2, 96, 5000, 500, empty, empty, empty), false, 100_000_000L, 0)
                    .isEmpty());
            assertEquals(new RtpStreamRewriter.SourcePacket(2, 5001), rewriter.sourceOf(103).orElseThrow());
            assertEquals(new RtpStreamRewriter.SourcePacket(1, 101), rewriter.sourceOf(101).orElseThrow());
        }

        static int mapped(RtpStreamRewriter rewriter, int sequence) throws RtpFormatException {
            var empty = Optional.<String>empty();
            return rewriter.map(packet(1, 96, sequence, sequence * 10L, empty, empty, empty),
                    false, 0).orElseThrow().sequence();
        }

        @Test
        @DisplayName("keeps forwarding a source for 200,000 packets across many sequence wraps")
        void longStream() throws RtpFormatException {
            var rewriter = RtpStreamRewriter.create(77, 90_000);
            rewriter.switchTo(1);
            var empty = Optional.<String>empty();
            var first = rewriter.map(packet(1, 96, 0, 0, empty, empty, empty), true, 0)
                    .orElseThrow().sequence();
            for (var index = 1; index < 200_000; index++) {
                assertEquals((first + index) & 0xFFFF, mapped(rewriter, index & 0xFFFF), "packet " + index);
            }
        }

        @Test
        @DisplayName("shifts the packets after a reservation and keeps late packets before it in their gap")
        void reservations() throws RtpFormatException {
            var rewriter = RtpStreamRewriter.create(77, 90_000);
            rewriter.switchTo(1);
            var empty = Optional.<String>empty();
            var base = rewriter.map(packet(1, 96, 65_530, 0, empty, empty, empty), true, 0)
                    .orElseThrow().sequence();
            assertEquals((base + 2) & 0xFFFF, mapped(rewriter, 65_532));
            assertEquals((base + 3) & 0xFFFF, rewriter.reserve(2));
            assertTrue(rewriter.sourceOf((base + 3) & 0xFFFF).isEmpty());
            assertEquals((base + 6) & 0xFFFF, mapped(rewriter, 65_534));
            assertEquals((base + 7) & 0xFFFF, rewriter.reserve(1));
            assertEquals((base + 9) & 0xFFFF, mapped(rewriter, 0), "across the source wrap");
            assertEquals((base + 1) & 0xFFFF, mapped(rewriter, 65_531), "late, before both reservations");
            assertEquals((base + 5) & 0xFFFF, mapped(rewriter, 65_533), "late, between the reservations");
            assertEquals((base + 8) & 0xFFFF, mapped(rewriter, 65_535), "late, after both reservations");
        }

        @Test
        @DisplayName("drops a late packet older than every reservation it remembers, and one beyond the lateness bound")
        void forgottenReservations() throws RtpFormatException {
            var rewriter = RtpStreamRewriter.create(77, 90_000);
            rewriter.switchTo(1);
            var empty = Optional.<String>empty();
            rewriter.map(packet(1, 96, 100, 0, empty, empty, empty), true, 0).orElseThrow();
            for (var index = 0; index < RtpStreamRewriter.MAX_ADJUSTMENTS + 1; index++) {
                mapped(rewriter, 102 + 2 * index);
                rewriter.reserve(1);
            }
            var late = packet(1, 96, 101, 0, empty, empty, empty);
            assertTrue(rewriter.map(late, false, 0).isEmpty());
            var newest = 102 + 2 * RtpStreamRewriter.MAX_ADJUSTMENTS;
            var gap = packet(1, 96, newest - 1, 0, empty, empty, empty);
            assertTrue(rewriter.map(gap, false, 0).isPresent(), "a remembered gap");
            for (var index = 1; index <= RtpStreamRewriter.MAX_LATENESS + 10; index++) {
                mapped(rewriter, (newest + index) & 0xFFFF);
            }
            var tooLate = packet(1, 96, newest + 2, 0, empty, empty, empty);
            assertTrue(rewriter.map(tooLate, false, 0).isEmpty());
        }
    }

    /// The missing packets of a [NackTracker] kept in a sorted map, as the tracker kept them before it used rings:
    /// the reference its answers are checked against.
    /// Runs [NackTracker#due(long, long)] and boxes what it found, for comparison.
    private static List<Long> due(NackTracker tracker, long nowNanos, long rttNanos) {
        var count = tracker.due(nowNanos, rttNanos);
        var out = new ArrayList<Long>(count);
        for (var index = 0; index < count; index++) {
            out.add((long) tracker.dueSequences()[index]);
        }
        return out;
    }

    /// Cuts unwrapped sequence numbers to their 16 wire bits.
    private static List<Long> wire(List<Long> sequences) {
        return sequences.stream().map(sequence -> sequence & 0xFFFF).toList();
    }

    private static final class NackModel {
        /// NackPolicy: the default policy tracks "1,000" missing packets; a larger gap clears the list.
        private static final int MAX_MISSING = 1000;
        /// RFC 3550 appendix A.1: `MAX_MISORDER = 100`.
        private static final long MAX_MISORDER = 100;
        /// NackPolicy: no longer asked for once it "falls 10,000 sequence numbers behind the newest one".
        private static final long MAX_PACKET_AGE = 10_000;
        /// NackPolicy: "100 ms times it while no round trip is known".
        private static final long DEFAULT_RTT_NANOS = 100_000_000L;
        /// NackPolicy: "never shorter than 10 ms".
        private static final long MIN_RETRY_NANOS = 10_000_000L;
        private final int maxRetries;
        private final java.util.TreeMap<Long, long[]> missing = new java.util.TreeMap<>();
        /// Packets recovered above the newest media packet, at most the list size above it when recovered (the
        /// tracker's documented window, a thousand packets for the default policy), which the gap the media stream
        /// then shows leaves out.
        private final java.util.TreeSet<Long> recoveredAhead = new java.util.TreeSet<>();
        private long highest = Long.MIN_VALUE;
        private long lowest = Long.MIN_VALUE;
        private boolean keyFrameNeeded;

        NackModel(int maxRetries) {
            this.maxRetries = maxRetries;
        }

        boolean onPacket(long sequence, boolean recovered) {
            var entry = missing.remove(sequence);
            var nacked = entry != null && entry[0] != Long.MIN_VALUE;
            if (recovered && highest != Long.MIN_VALUE && sequence > highest && sequence - highest <= MAX_MISSING) {
                recoveredAhead.add(sequence);
            }
            if (recovered || highest == Long.MIN_VALUE || sequence <= highest) {
                if (!recovered && highest == Long.MIN_VALUE) {
                    highest = sequence;
                    lowest = sequence;
                } else if (!recovered && sequence < lowest && highest - sequence <= MAX_MISORDER) {
                    if (missing.size() + lowest - sequence - 1 > MAX_MISSING) {
                        missing.clear();
                        keyFrameNeeded = true;
                        lowest = Long.MIN_VALUE;
                        return nacked;
                    }
                    for (var s = sequence + 1; s < lowest; s++) {
                        missing.put(s, new long[]{Long.MIN_VALUE, 0});
                    }
                    lowest = sequence;
                }
                return nacked;
            }
            // The packets recovered ahead inside the gap are not missing, so they do not count toward the list size,
            // the rule NackTrackerModelTest checks too
            var added = new ArrayList<Long>();
            for (var s = highest + 1; s < sequence; s++) {
                if (!recoveredAhead.contains(s)) {
                    added.add(s);
                }
            }
            if (missing.size() + added.size() > MAX_MISSING) {
                missing.clear();
                keyFrameNeeded = true;
                lowest = Long.MIN_VALUE;
            } else {
                for (var s : added) {
                    missing.put(s, new long[]{Long.MIN_VALUE, 0});
                }
            }
            recoveredAhead.headSet(sequence, true).clear();
            highest = sequence;
            clearUpTo(sequence - MAX_PACKET_AGE);
            return nacked;
        }

        List<Long> due(long nowNanos, long rttNanos) {
            var interval = Math.max(MIN_RETRY_NANOS, rttNanos < 0 ? DEFAULT_RTT_NANOS : rttNanos);
            var out = new ArrayList<Long>();
            for (var iterator = missing.entrySet().iterator(); iterator.hasNext(); ) {
                var entry = iterator.next();
                var state = entry.getValue();
                if (state[0] != Long.MIN_VALUE && nowNanos - state[0] < interval) {
                    continue;
                }
                if (state[1] >= maxRetries) {
                    iterator.remove();
                    continue;
                }
                state[1]++;
                state[0] = nowNanos;
                out.add(entry.getKey());
            }
            return out;
        }

        boolean takeKeyFrameNeeded() {
            var needed = keyFrameNeeded;
            keyFrameNeeded = false;
            return needed;
        }

        void clearUpTo(long sequence) {
            if (lowest < sequence) {
                lowest = Long.MIN_VALUE;
            }
            missing.headMap(sequence).clear();
        }

        int missingCount() {
            return missing.size();
        }
    }
}
