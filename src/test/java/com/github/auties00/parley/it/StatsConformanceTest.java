package com.github.auties00.parley.it;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.peer.Configuration;
import com.github.auties00.parley.peer.Encoding;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.RemoteTrackMode;
import com.github.auties00.parley.peer.TransceiverDirection;
import com.github.auties00.parley.peer.TransceiverInit;
import com.github.auties00.parley.datachannel.DataChannelState;
import com.github.auties00.parley.stats.CodecStats;
import com.github.auties00.parley.stats.DataChannelStats;
import com.github.auties00.parley.stats.InboundRtpStreamStats;
import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import com.github.auties00.parley.stats.PeerConnectionStats;
import com.github.auties00.parley.stats.QualityLimitationReason;
import com.github.auties00.parley.stats.RemoteInboundRtpStreamStats;
import com.github.auties00.parley.stats.RtcStats;
import com.github.auties00.parley.stats.RtcStatsType;
import com.github.auties00.parley.stats.StatsReport;
import com.github.auties00.parley.stats.TransportStats;
import com.github.auties00.parley.dtls.DtlsState;
import com.github.auties00.parley.ice.IceTransportState;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;
import java.util.function.Supplier;

import static com.github.auties00.parley.it.Loopback.connect;
import static com.github.auties00.parley.it.Loopback.peer;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.audioWriter;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.videoWriter;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks the webrtc-stats lifetime and selection rules on two connected peers: inbound streams exist from their
/// first packet, a receiver's report follows its streams whatever SSRCs the SDP signalled, data channel ids are unique
/// and closed channels leave the report, and bandwidth limitation follows congestion control.
@DisplayName("statistics conformance")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class StatsConformanceTest {
    /// {@return the first report `supplier` gives that `condition` accepts, or the last one after the timeout}
    private static StatsReport awaitStats(Supplier<StatsReport> supplier, Predicate<StatsReport> condition)
            throws InterruptedException {
        var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
        var report = supplier.get();
        while (!condition.test(report) && System.nanoTime() < deadline) {
            Thread.sleep(20);
            report = supplier.get();
        }
        return report;
    }

    @Test
    @DisplayName("reports an inbound-rtp stream only from its first packet on, with the SSRC it learned")
    void inboundFromFirstPacket() throws Exception {
        try (var a = peer(); var b = peer()) {
            var track = LocalTrack.audio("mic");
            a.pc.addTrack(track, List.of());
            connect(a, b);
            b.await(PeerConnectionEvent.Track.class, event -> true);
            assertTrue(b.pc.getStats().all(InboundRtpStreamStats.class).isEmpty(),
                    "no inbound-rtp before the first packet");
            try (var _ = audioWriter(track)) {
                var report = awaitStats(b.pc::getStats, stats -> !stats.all(InboundRtpStreamStats.class).isEmpty());
                var inbound = report.all(InboundRtpStreamStats.class);
                assertEquals(1, inbound.size());
                assertTrue(inbound.getFirst().packetsReceived() > 0);
                assertNotEquals(0, inbound.getFirst().ssrc());
            }
        }
    }

    @Test
    @DisplayName("reports no codec before an RTP stream names it, as a receive-only section waits for its first packet")
    void codecOnlyWhileReferenced() throws Exception {
        try (var a = peer(); var b = peer()) {
            var track = LocalTrack.audio("mic");
            a.pc.addTrack(track, List.of());
            connect(a, b);
            b.await(PeerConnectionEvent.Track.class, event -> true);
            var idle = b.pc.getStats();
            assertTrue(idle.all(InboundRtpStreamStats.class).isEmpty());
            assertTrue(idle.all(CodecStats.class).isEmpty(), "a codec no stream names: " + idle.all(CodecStats.class));
            try (var _ = audioWriter(track)) {
                var report = awaitStats(b.pc::getStats, stats -> !stats.all(InboundRtpStreamStats.class).isEmpty());
                var inbound = report.all(InboundRtpStreamStats.class).getFirst();
                assertEquals(List.of(inbound.codecId().orElseThrow()),
                        report.all(CodecStats.class).stream().map(CodecStats::id).toList());
            }
        }
    }

    @Test
    @DisplayName("reports a decode codec entry with the local format parameters when the two sides' Opus fmtp differ")
    void codecPerDirection() throws Exception {
        var stereo = Map.of("stereo", "1", "useinbandfec", "1", "maxplaybackrate", "48000");
        try (var a = peer(); var b = peer(builder -> builder.codecs(Configuration.builder().build().codecs().stream()
                .map(codec -> codec.mimeType().equalsIgnoreCase("audio/opus")
                        ? new Codec(codec.mimeType(), codec.clockRate(), codec.channels(), stereo) : codec)
                .toList()))) {
            var mine = LocalTrack.audio("mine");
            var theirs = LocalTrack.audio("theirs");
            a.pc.addTrack(mine, List.of());
            b.pc.addTrack(theirs, List.of());
            connect(a, b);
            try (var _ = audioWriter(mine); var _ = audioWriter(theirs)) {
                // an outbound-rtp object exists from the answer, but names its codec only once a packet was sent
                var report = awaitStats(a.pc::getStats, stats -> !stats.all(InboundRtpStreamStats.class).isEmpty()
                        && stats.all(OutboundRtpStreamStats.class).stream()
                        .anyMatch(outbound -> outbound.codecId().isPresent()));
                var inbound = report.all(InboundRtpStreamStats.class).getFirst();
                var outbound = report.all(OutboundRtpStreamStats.class).getFirst();
                assertNotEquals(outbound.codecId(), inbound.codecId(), "one codec object for both directions");
                var encode = report.get(outbound.codecId().orElseThrow()).map(CodecStats.class::cast).orElseThrow();
                var decode = report.get(inbound.codecId().orElseThrow()).map(CodecStats.class::cast).orElseThrow();
                assertEquals(encode.payloadType(), decode.payloadType());
                assertEquals(Optional.of("maxplaybackrate=48000;stereo=1;useinbandfec=1"), encode.sdpFmtpLine());
                var local = a.pc.localDescription().orElseThrow().sdp().lines()
                        .filter(line -> line.startsWith("a=fmtp:" + decode.payloadType() + " ")).findFirst()
                        .orElseThrow().substring(("a=fmtp:" + decode.payloadType() + " ").length()).strip();
                assertEquals(Optional.of(local), decode.sdpFmtpLine());
            }
        }
    }

    @Test
    @DisplayName("counts the RFC 8888 feedback messages a transport sends and receives, and reports none without it")
    void ccfbMessages() throws Exception {
        try (var a = peer(); var b = peer()) {
            var track = LocalTrack.audio("mic");
            a.pc.addTrack(track, List.of());
            connect(a, b);
            try (var _ = audioWriter(track)) {
                var received = awaitStats(a.pc::getStats, stats -> stats.all(TransportStats.class).stream()
                        .anyMatch(transport -> transport.ccfbMessagesReceived().orElse(0) >= 3))
                        .all(TransportStats.class).getFirst();
                assertTrue(received.ccfbMessagesReceived().orElseThrow() >= 3, "received: " + received);
                assertTrue(received.ccfbMessagesSent().isPresent(), "negotiated, so counted: " + received);
                var sent = awaitStats(b.pc::getStats, stats -> stats.all(TransportStats.class).stream()
                        .anyMatch(transport -> transport.ccfbMessagesSent().orElse(0) >= 3))
                        .all(TransportStats.class).getFirst();
                assertTrue(sent.ccfbMessagesSent().orElseThrow() >= 3, "sent: " + sent);
            }
        }
        try (var a = peer(); var b = peer()) {
            a.pc.createDataChannel("only");
            connect(a, b);
            var transport = a.pc.getStats().all(TransportStats.class).getFirst();
            assertTrue(transport.ccfbMessagesSent().isEmpty() && transport.ccfbMessagesReceived().isEmpty(),
                    "no media section negotiates RFC 8888 feedback: " + transport);
        }
    }

    @Test
    @DisplayName("estimates the packets the peer received from its receiver reports, and counts RFC 8888 reported losses")
    void receivedAndReportedLoss() throws Exception {
        var lossy = new LossyStack(LossyStack.Direction.RECEIVE, 10, 300);
        try (var a = peer(); var b = peer(builder -> builder.networkStack(lossy))) {
            var track = LocalTrack.video("cam");
            a.pc.addTrack(track, List.of());
            connect(a, b);
            try (var _ = videoWriter(track, 1000, List.of())) {
                var report = awaitStats(a.pc::getStats, stats -> stats.all(RemoteInboundRtpStreamStats.class).stream()
                        .anyMatch(remote -> remote.packetsReceived() >= 100
                                && remote.packetsReportedAsLost().orElse(0) > 0));
                var remote = report.all(RemoteInboundRtpStreamStats.class).getFirst();
                var outbound = report.get(remote.localId()).map(OutboundRtpStreamStats.class::cast).orElseThrow();
                assertTrue(remote.packetsReceived() >= 100, "packets received: " + remote);
                assertTrue(remote.packetsReceived() <= outbound.packetsSent(), remote + " " + outbound);
                assertTrue(remote.packetsReportedAsLost().orElseThrow() > 0, "ccfb reported no loss: " + remote);
                var inbound = awaitStats(b.pc::getStats, stats -> stats.all(InboundRtpStreamStats.class).stream()
                        .anyMatch(stream -> stream.packetsReportedAsLost().orElse(0) > 0))
                        .all(InboundRtpStreamStats.class).getFirst();
                assertTrue(inbound.packetsReportedAsLost().orElseThrow() > 0, "ccfb reported no loss: " + inbound);
                assertTrue(inbound.packetsReportedAsLostButRecovered().orElseThrow()
                        <= inbound.packetsReportedAsLost().orElseThrow());
            }
        }
    }

    @Test
    @DisplayName("reports the target and minimum delays of a video jitter buffer, the target at least its setting")
    void videoJitterBufferDelays() throws Exception {
        try (var a = peer(); var b = peer()) {
            var track = LocalTrack.video("cam");
            a.pc.addTrack(track, List.of());
            connect(a, b);
            var receiver = b.await(PeerConnectionEvent.Track.class, event -> true).receiver();
            receiver.setJitterBufferTarget(java.time.Duration.ofMillis(150));
            try (var _ = videoWriter(track, 1000, List.of())) {
                var report = awaitStats(receiver::getStats, stats -> stats.all(InboundRtpStreamStats.class).stream()
                        .anyMatch(inbound -> inbound.jitterBufferEmittedCount() >= 10));
                var inbound = report.all(InboundRtpStreamStats.class).getFirst();
                var emitted = inbound.jitterBufferEmittedCount();
                assertTrue(emitted >= 10, "frames emitted: " + report);
                assertTrue(inbound.jitterBufferTargetDelay() >= 0.15 * emitted * 0.9,
                        "target delay " + inbound.jitterBufferTargetDelay() + " for " + emitted + " frames");
                assertTrue(inbound.jitterBufferMinimumDelay() <= inbound.jitterBufferTargetDelay());
                assertTrue(inbound.jitterBufferDelay() + 1e-9 >= inbound.jitterBufferTargetDelay() * 0.9,
                        "delay " + inbound.jitterBufferDelay() + " target " + inbound.jitterBufferTargetDelay());
            }
        }
    }

    @Test
    @DisplayName("releases VP8 protected by ULPFEC in RED without waiting for the FEC packets' sequence numbers")
    void ulpfecNumbersHoldNoFrame() throws Exception {
        try (var a = peer(); var b = peer()) {
            var track = LocalTrack.video("cam");
            a.pc.addTrack(track, List.of());
            connect(a, b);
            var receiver = b.await(PeerConnectionEvent.Track.class, event -> true).receiver();
            try (var _ = videoWriter(track, 1000, List.of())) {
                var inbound = awaitStats(receiver::getStats, stats -> stats.all(InboundRtpStreamStats.class).stream()
                        .anyMatch(stream -> stream.jitterBufferEmittedCount() >= 30 && stream.fecPacketsReceived() > 0))
                        .all(InboundRtpStreamStats.class).getFirst();
                assertTrue(inbound.fecPacketsReceived() > 0, "the default catalog sent no ULPFEC: " + inbound);
                // Each frame after an FEC packet waited the whole wait budget, about 300 ms, for its number
                var perFrame = inbound.jitterBufferMinimumDelay() / inbound.jitterBufferEmittedCount();
                assertTrue(perFrame < 0.1, "frames waited " + perFrame + " s each on a loopback link: " + inbound);
            }
        }
    }

    @Test
    @DisplayName("stops holding video frames to a receiver's jitter buffer target once it is cleared")
    void clearedVideoJitterBufferTarget() throws Exception {
        try (var a = peer(); var b = peer()) {
            var track = LocalTrack.video("cam");
            a.pc.addTrack(track, List.of());
            connect(a, b);
            var receiver = b.await(PeerConnectionEvent.Track.class, event -> true).receiver();
            receiver.setJitterBufferTarget(java.time.Duration.ofMillis(300));
            try (var _ = videoWriter(track, 1000, List.of())) {
                var held = awaitStats(receiver::getStats, stats -> stats.all(InboundRtpStreamStats.class).stream()
                        .anyMatch(inbound -> inbound.jitterBufferEmittedCount() >= 10))
                        .all(InboundRtpStreamStats.class).getFirst();
                assertTrue(held.jitterBufferTargetDelay() >= 0.3 * held.jitterBufferEmittedCount() * 0.9,
                        "the target was not applied: " + held);
                receiver.clearJitterBufferTarget();
                assertEquals(Optional.empty(), receiver.jitterBufferTarget());
                // The frames held to the target when it was cleared still leave at it, so the frames counted
                // start after them
                var cleared = awaitStats(receiver::getStats, stats -> stats.all(InboundRtpStreamStats.class).stream()
                        .anyMatch(inbound -> inbound.jitterBufferEmittedCount() >= held.jitterBufferEmittedCount() + 15))
                        .all(InboundRtpStreamStats.class).getFirst();
                var later = awaitStats(receiver::getStats, stats -> stats.all(InboundRtpStreamStats.class).stream()
                        .anyMatch(inbound -> inbound.jitterBufferEmittedCount() >= cleared.jitterBufferEmittedCount() + 20))
                        .all(InboundRtpStreamStats.class).getFirst();
                var frames = later.jitterBufferEmittedCount() - cleared.jitterBufferEmittedCount();
                assertTrue(frames >= 20, "frames emitted after the clear: " + later);
                var perFrame = (later.jitterBufferTargetDelay() - cleared.jitterBufferTargetDelay()) / frames;
                assertTrue(perFrame < 0.15, "frames are still held " + perFrame + " s each: " + later);
            }
        }
    }

    @Test
    @DisplayName("selects a simulcast receiver's inbound streams by the receiver, not by signalled SSRCs")
    void simulcastReceiver() throws Exception {
        try (var a = peer(); var b = peer(builder -> builder.remoteTrackMode(RemoteTrackMode.RAW_PACKETS))) {
            var track = LocalTrack.video("cam");
            a.pc.addTransceiver(track, TransceiverInit.builder()
                    .direction(TransceiverDirection.SENDONLY)
                    .sendEncodings(List.of(Encoding.ofRid("h"), Encoding.ofRid("m").withScaleResolutionDownBy(2),
                            Encoding.ofRid("l").withScaleResolutionDownBy(4)))
                    .build());
            connect(a, b);
            var receiver = b.await(PeerConnectionEvent.Track.class, event -> true).receiver();
            try (var _ = videoWriter(track, 1000, List.of("h", "m", "l"))) {
                var report = awaitStats(receiver::getStats,
                        stats -> stats.all(InboundRtpStreamStats.class).size() == 3);
                assertEquals(3, report.all(InboundRtpStreamStats.class).size(), "inbound streams: " + report);
                assertTrue(report.all(InboundRtpStreamStats.class).stream()
                        .allMatch(inbound -> inbound.trackIdentifier().equals(Optional.of(receiver.track().id()))));
            }
        }
    }

    @Test
    @DisplayName("gives same-label channels distinct ids and keeps reporting a closed channel's final counters")
    void dataChannels() throws Exception {
        try (var a = peer(); var b = peer()) {
            var first = a.pc.createDataChannel("file");
            var second = a.pc.createDataChannel("file");
            var channels = a.pc.getStats().all(DataChannelStats.class);
            assertEquals(2, channels.size(), "two channels with one label before the association: " + channels);
            assertNotEquals(channels.get(0).id(), channels.get(1).id());
            connect(a, b);
            assertTrue(first.awaitOpen(Loopback.TIMEOUT));
            assertTrue(second.awaitOpen(Loopback.TIMEOUT));
            first.send("hello");
            first.close();
            assertTrue(first.awaitClosed(Loopback.TIMEOUT));
            var afterClose = a.pc.getStats().all(DataChannelStats.class);
            assertEquals(2, afterClose.size(), "a closed channel is still reported");
            var closed = afterClose.stream().filter(stats -> stats.state() == DataChannelState.CLOSED)
                    .findFirst().orElseThrow();
            assertEquals(1, closed.messagesSent());
            var later = a.pc.getStats().all(DataChannelStats.class);
            assertEquals(2, later.size(), "and reported again by the next call");
            var closedLater = later.stream().filter(stats -> stats.state() == DataChannelState.CLOSED)
                    .findFirst().orElseThrow();
            assertEquals(closed.id(), closedLater.id());
            assertEquals(1, closedLater.messagesSent());
        }
    }

    @Test
    @DisplayName("reports a jitter-buffered track's source as of the frame last delivered, not the packet last received")
    void sourcesAtPlayout() throws Exception {
        try (var a = peer(); var b = peer()) {
            var track = LocalTrack.audio("mic");
            a.pc.addTrack(track, List.of());
            connect(a, b);
            var receiver = b.await(PeerConnectionEvent.Track.class, event -> true).receiver();
            var matching = new java.util.concurrent.atomic.AtomicInteger();
            var ahead = new java.util.concurrent.atomic.AtomicInteger();
            receiver.setTransform((frame, output) -> {
                var sources = receiver.getSynchronizationSources();
                if (!sources.isEmpty()) {
                    (sources.getFirst().rtpTimestamp() == frame.rtpTimestamp() ? matching : ahead).incrementAndGet();
                }
                output.accept(frame);
            });
            try (var _ = audioWriter(track)) {
                var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
                while (matching.get() + ahead.get() < 100 && System.nanoTime() < deadline) {
                    Thread.sleep(50);
                }
            }
            var total = matching.get() + ahead.get();
            assertTrue(total >= 100, "frames delivered: " + total);
            // The jitter buffer holds later packets while it plays a frame; the source describes the played frame
            assertTrue(matching.get() >= total * 9 / 10, matching + " of " + total + " frames matched their source");
        }
    }

    @Test
    @DisplayName("counts a data channel as closed once it leaves the open state, before its stream reset completes")
    void dataChannelsClosedOnLeavingOpen() throws Exception {
        var stack = LoopbackOnlyStack.create();
        try (var a = peer(builder -> builder.networkStack(stack)); var b = peer()) {
            var channel = a.pc.createDataChannel("chat");
            connect(a, b);
            assertTrue(channel.awaitOpen(Loopback.TIMEOUT));
            var opened = a.pc.getStats().all(PeerConnectionStats.class).getFirst();
            assertEquals(1, opened.dataChannelsOpened());
            assertEquals(0, opened.dataChannelsClosed());
            // Every datagram this side sends is lost, so the stream reset the close starts never completes
            stack.setLoss(1.0, 0);
            channel.close();
            assertEquals(DataChannelState.CLOSING, channel.readyState());
            var closing = a.pc.getStats().all(PeerConnectionStats.class).getFirst();
            assertEquals(1, closing.dataChannelsClosed(), "a closing channel has left the open state");
            assertEquals(1, a.pc.getStats().all(PeerConnectionStats.class).getFirst().dataChannelsClosed(),
                    "and is counted once");
            stack.setLoss(0, 0);
        }
    }

    @Test
    @DisplayName("reports bandwidth limitation while congestion control holds a sender that writes more than its target")
    void bandwidthLimitation() throws Exception {
        var stack = LoopbackOnlyStack.create();
        try (var a = peer(builder -> builder.networkStack(stack)); var b = peer()) {
            var track = LocalTrack.video("cam");
            a.pc.addTrack(track, List.of());
            connect(a, b);
            // A 2 Mbit/s link keeps the estimate below the 10 Mbit/s ceiling: on a bare loopback it can reach the
            // ceiling, which is no limitation, before a loaded host's writer shows its demand
            stack.setBandwidth(2_000_000, Duration.ofMillis(300));
            // 30,000-byte frames at 30 fps are 7.2 Mbit/s, far above the 300 kbit/s the estimate starts from
            try (var _ = videoWriter(track, 30_000, List.of())) {
                var report = awaitStats(a.pc::getStats, stats -> stats.all(OutboundRtpStreamStats.class).stream()
                        .anyMatch(outbound -> outbound.qualityLimitationReason()
                                .equals(Optional.of(QualityLimitationReason.BANDWIDTH))));
                var outbound = report.all(OutboundRtpStreamStats.class).getFirst();
                assertEquals(Optional.of(QualityLimitationReason.BANDWIDTH), outbound.qualityLimitationReason(),
                        "the sender sends what its target lets it, below the configured maximum");
                var later = awaitStats(a.pc::getStats, stats -> stats.all(OutboundRtpStreamStats.class).getFirst()
                        .qualityLimitationDurations().getOrDefault(QualityLimitationReason.BANDWIDTH, 0.0) > 0);
                assertTrue(later.all(OutboundRtpStreamStats.class).getFirst().qualityLimitationDurations()
                        .get(QualityLimitationReason.BANDWIDTH) > 0);
            }
        }
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("reports no limitation for a sender that writes far less than its target")
    void applicationLimited() throws Exception {
        try (var a = peer(); var b = peer()) {
            var track = LocalTrack.video("cam");
            a.pc.addTrack(track, List.of());
            connect(a, b);
            try (var _ = videoWriter(track, 1000, List.of())) {
                // About 240 kbit/s of media payload: the estimate soon allows far more, as no congestion shows
                var start = System.nanoTime();
                OutboundRtpStreamStats outbound = null;
                while (System.nanoTime() - start < 6_000_000_000L) {
                    Thread.sleep(500);
                    outbound = a.pc.getStats().all(OutboundRtpStreamStats.class).getFirst();
                }
                assertEquals(Optional.of(QualityLimitationReason.NONE), outbound.qualityLimitationReason());
                var durations = outbound.qualityLimitationDurations();
                var total = durations.values().stream().mapToDouble(Double::doubleValue).sum();
                assertTrue(durations.get(QualityLimitationReason.BANDWIDTH) < total / 10,
                        "an application-limited sender is not limited by bandwidth: " + durations);
            }
        }
    }

    /// {@return the ids the objects of `report` name in their `...Id` members that the report holds no object for}
    static List<String> danglingIds(StatsReport report) {
        var dangling = new ArrayList<String>();
        for (var stats : report.all(RtcStats.class)) {
            for (var component : stats.getClass().getRecordComponents()) {
                if (!component.getName().endsWith("Id")) {
                    continue;
                }
                try {
                    var value = component.getAccessor().invoke(stats);
                    var id = value instanceof Optional<?> optional ? optional.orElse(null) : value;
                    if (id instanceof String referenced && report.get(referenced).isEmpty()) {
                        dangling.add(stats.id() + "." + component.getName() + "=" + referenced);
                    }
                } catch (ReflectiveOperationException exception) {
                    throw new AssertionError(exception);
                }
            }
        }
        return dangling;
    }

    @Test
    @DisplayName("keeps the transport, its candidates, pairs and certificates after close, so every id still resolves")
    void transportsAfterClose() throws Exception {
        try (var a = peer(); var b = peer()) {
            var track = LocalTrack.audio("mic");
            a.pc.addTrack(track, List.of());
            connect(a, b);
            b.await(PeerConnectionEvent.Track.class, event -> true);
            try (var _ = audioWriter(track)) {
                awaitStats(b.pc::getStats, stats -> !stats.all(InboundRtpStreamStats.class).isEmpty());
                awaitStats(a.pc::getStats, stats -> !stats.all(com.github.auties00.parley.stats
                        .RemoteInboundRtpStreamStats.class).isEmpty());
            }
            for (var peer : List.of(a, b)) {
                var before = peer.pc.getStats();
                var transport = before.all(TransportStats.class).getFirst();
                var pair = transport.selectedCandidatePairId().orElseThrow();
                peer.pc.close();
                for (var report : List.of(peer.pc.getStats(), peer.pc.getStats())) {
                    assertEquals(List.of(), danglingIds(report), "ids without an object after close: " + report);
                    var closed = report.get(transport.id(), TransportStats.class).orElseThrow();
                    assertEquals(Optional.of(pair), closed.selectedCandidatePairId());
                    assertTrue(report.get(pair).isPresent(), "the selected pair is kept");
                    assertEquals(IceTransportState.CLOSED, closed.iceState());
                    assertEquals(DtlsState.CLOSED, closed.dtlsState());
                    assertTrue(closed.packetsSent() >= transport.packetsSent());
                    for (var type : List.of(RtcStatsType.TRANSPORT, RtcStatsType.CANDIDATE_PAIR,
                            RtcStatsType.LOCAL_CANDIDATE, RtcStatsType.REMOTE_CANDIDATE, RtcStatsType.CERTIFICATE)) {
                        assertEquals(count(before, type), count(report, type), type + " objects after close");
                    }
                }
            }
        }
    }

    /// {@return how many objects of `type` `report` holds}
    private static long count(StatsReport report, RtcStatsType type) {
        return report.all(RtcStats.class).stream().filter(stats -> stats.type() == type).count();
    }
}
