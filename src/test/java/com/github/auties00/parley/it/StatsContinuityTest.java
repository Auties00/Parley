package com.github.auties00.parley.it;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.peer.JsepDescription;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.PeerConnectionState;
import com.github.auties00.parley.peer.TransceiverDirection;
import com.github.auties00.parley.stats.AudioPlayoutStats;
import com.github.auties00.parley.stats.IceCandidatePairStats;
import com.github.auties00.parley.stats.InboundRtpStreamStats;
import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import com.github.auties00.parley.stats.RemoteOutboundRtpStreamStats;
import com.github.auties00.parley.stats.RtcStats;
import com.github.auties00.parley.stats.StatsReport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.URI;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;
import java.util.function.Supplier;
import java.util.stream.Collectors;

import static com.github.auties00.parley.it.Loopback.connect;
import static com.github.auties00.parley.it.Loopback.negotiate;
import static com.github.auties00.parley.it.Loopback.peer;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.audioWriter;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.videoWriter;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Statistics counters keep growing under the same id across renegotiations and restarts that keep the stream, as
/// webrtc-stats defines them: a section added beside an unchanged one, a send stream rebuilt for a new
/// configuration, and a DTLS restart that keeps the sender's SSRC.
@DisplayName("statistics continuity")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class StatsContinuityTest {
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

    /// {@return the inbound audio statistics of a report}
    private static InboundRtpStreamStats inboundAudio(StatsReport report) {
        return report.all(InboundRtpStreamStats.class).stream().filter(stats -> stats.kind() == MediaKind.AUDIO)
                .findFirst().orElseThrow();
    }

    /// {@return the outbound statistics of a report of the given kind}
    private static OutboundRtpStreamStats outbound(StatsReport report, MediaKind kind) {
        return report.all(OutboundRtpStreamStats.class).stream().filter(stats -> stats.kind() == kind)
                .findFirst().orElseThrow();
    }

    @Test
    @DisplayName("adding video to an audio call keeps the audio receive stream and its inbound counters")
    void videoAddedToAudio() throws Exception {
        try (var a = peer(); var b = peer()) {
            var mic = LocalTrack.audio("mic");
            a.pc.addTrack(mic, "s");
            connect(a, b);
            b.await(PeerConnectionEvent.Track.class, event -> true);
            try (var _ = audioWriter(mic)) {
                awaitStats(b.pc::getStats, report -> report.all(InboundRtpStreamStats.class).stream()
                        .anyMatch(stats -> stats.packetsReceived() >= 20));
            }
            Thread.sleep(200);
            var before = inboundAudio(b.pc.getStats());
            a.pc.addTransceiver(MediaKind.VIDEO);
            negotiate(a, b);
            Thread.sleep(300);
            var after = inboundAudio(b.pc.getStats());
            assertEquals(before.id(), after.id());
            assertTrue(after.packetsReceived() >= before.packetsReceived(),
                    "packetsReceived went from " + before.packetsReceived() + " to " + after.packetsReceived());
            assertTrue(after.bytesReceived() >= before.bytesReceived());
        }
    }

    @Test
    @DisplayName("qualityLimitationDurations keep growing when a renegotiation rebuilds the video send stream")
    void limitationAcrossReplacement() throws Exception {
        try (var a = peer(); var b = peer()) {
            var cam = LocalTrack.video("cam");
            var sender = a.pc.addTrack(cam, List.of());
            connect(a, b);
            try (var _ = videoWriter(cam, 1000, List.of())) {
                var first = awaitStats(a.pc::getStats, report -> report.all(OutboundRtpStreamStats.class).stream()
                        .anyMatch(stats -> total(stats) > 0.5));
                var before = outbound(first, MediaKind.VIDEO);
                assertTrue(total(before) > 0.5, "durations " + before.qualityLimitationDurations());
                var transceiver = a.pc.getTransceivers().stream()
                        .filter(candidate -> candidate.sender() == sender).findFirst().orElseThrow();
                var orientation = URI.create("urn:3gpp:video-orientation");
                assertTrue(transceiver.headerExtensionsToNegotiate().stream()
                        .anyMatch(extension -> extension.uri().equals(orientation)));
                transceiver.setHeaderExtensionsToNegotiate(transceiver.headerExtensionsToNegotiate().stream()
                        .map(extension -> extension.uri().equals(orientation)
                                ? extension.withDirection(TransceiverDirection.STOPPED) : extension)
                        .toList());
                negotiate(a, b);
                var after = outbound(a.pc.getStats(), MediaKind.VIDEO);
                assertEquals(before.id(), after.id());
                assertTrue(total(after) >= total(before), "durations went from "
                        + before.qualityLimitationDurations() + " to " + after.qualityLimitationDurations());
                assertTrue(after.packetsSent() >= before.packetsSent());
            }
        }
    }

    @Test
    @DisplayName("a DTLS restart that keeps the sender's SSRC continues its outbound counters")
    void outboundAcrossDtlsRestart() throws Exception {
        try (var a = peer(); var b = peer()) {
            var mic = LocalTrack.audio("mic");
            a.pc.addTrack(mic, "s");
            connect(a, b);
            try (var _ = audioWriter(mic)) {
                awaitStats(a.pc::getStats, report -> report.all(OutboundRtpStreamStats.class).stream()
                        .anyMatch(stats -> stats.packetsSent() >= 20));
            }
            Thread.sleep(200);
            var before = outbound(a.pc.getStats(), MediaKind.AUDIO);
            a.pc.setLocalDescription(a.pc.createOffer());
            var offer = a.gatheredDescription();
            var restarted = new JsepDescription(offer.type(), offer.sdp().replaceAll("a=tls-id:\\S+",
                    "a=tls-id:restarted0123456789abcdef"));
            b.pc.setRemoteDescription(restarted);
            b.pc.setLocalDescription(b.pc.createAnswer());
            a.pc.setRemoteDescription(b.gatheredDescription());
            var after = awaitStats(a.pc::getStats, report -> report.all(OutboundRtpStreamStats.class).stream()
                    .anyMatch(stats -> stats.kind() == MediaKind.AUDIO));
            var stats = outbound(after, MediaKind.AUDIO);
            assertEquals(before.id(), stats.id(), "the sender keeps its SSRC");
            assertTrue(stats.packetsSent() >= before.packetsSent(),
                    "packetsSent went from " + before.packetsSent() + " to " + stats.packetsSent());
            assertTrue(stats.bytesSent() >= before.bytesSent());
        }
    }

    @Test
    @DisplayName("a sender that stops and resumes sending continues its outbound counters under the same id")
    void outboundAcrossDirectionChange() throws Exception {
        try (var a = peer(); var b = peer()) {
            var mic = LocalTrack.audio("mic");
            a.pc.addTrack(mic, "s");
            connect(a, b);
            try (var _ = audioWriter(mic)) {
                awaitStats(a.pc::getStats, report -> report.all(OutboundRtpStreamStats.class).stream()
                        .anyMatch(stats -> stats.packetsSent() >= 20));
                var before = outbound(a.pc.getStats(), MediaKind.AUDIO);
                var transceiver = a.pc.getTransceivers().getFirst();
                transceiver.setDirection(TransceiverDirection.INACTIVE);
                negotiate(a, b);
                transceiver.setDirection(TransceiverDirection.SENDRECV);
                negotiate(a, b);
                awaitStats(a.pc::getStats, report -> report.all(OutboundRtpStreamStats.class).stream()
                        .anyMatch(stats -> stats.kind() == MediaKind.AUDIO
                                && stats.packetsSent() > before.packetsSent()));
                var received = inboundAudio(b.pc.getStats()).packetsReceived();
                var stats = outbound(a.pc.getStats(), MediaKind.AUDIO);
                assertEquals(before.id(), stats.id(), "the sender keeps its SSRC");
                assertTrue(stats.packetsSent() >= received, "packetsSent " + stats.packetsSent()
                        + " is below the " + received + " packets the peer received");
                assertTrue(stats.packetsSent() > before.packetsSent(),
                        "packetsSent went from " + before.packetsSent() + " to " + stats.packetsSent());
                assertTrue(stats.bytesSent() > before.bytesSent(),
                        "bytesSent went from " + before.bytesSent() + " to " + stats.bytesSent());
            }
        }
    }

    @Test
    @DisplayName("a sender on hold keeps its outbound, remote inbound and media source objects, with frozen counters")
    void outboundWhileOnHold() throws Exception {
        try (var a = peer(); var b = peer()) {
            var mic = LocalTrack.audio("mic");
            a.pc.addTrack(mic, "s");
            connect(a, b);
            try (var _ = audioWriter(mic)) {
                var first = awaitStats(a.pc::getStats, report -> report.all(OutboundRtpStreamStats.class).stream()
                        .anyMatch(stats -> stats.packetsSent() >= 20 && stats.remoteId().isPresent()));
                var before = outbound(first, MediaKind.AUDIO);
                var transceiver = a.pc.getTransceivers().getFirst();
                transceiver.setDirection(TransceiverDirection.INACTIVE);
                negotiate(a, b);
                var held = a.pc.getStats();
                var paused = outbound(held, MediaKind.AUDIO);
                assertEquals(before.id(), paused.id());
                assertTrue(held.get(paused.remoteId().orElseThrow()).isPresent(), "the remote-inbound object stays");
                assertTrue(held.get(paused.mediaSourceId().orElseThrow()).isPresent(), "the media source stays");
                assertTrue(held.get(paused.codecId().orElseThrow()).isPresent(), "the codec it names stays");
                Thread.sleep(300);
                var later = outbound(a.pc.getStats(), MediaKind.AUDIO);
                assertEquals(paused.packetsSent(), later.packetsSent(), "the counters freeze on hold");
                // removeTrack holds the sender the same way
                transceiver.setDirection(TransceiverDirection.SENDRECV);
                negotiate(a, b);
                a.pc.removeTrack(transceiver.sender());
                negotiate(a, b);
                assertEquals(before.id(), outbound(a.pc.getStats(), MediaKind.AUDIO).id());
            }
        }
    }

    @Test
    @DisplayName("a stopping transceiver keeps its RTP stream objects until the negotiation that stops it")
    void streamsUntilStopped() throws Exception {
        try (var a = peer(); var b = peer()) {
            var mic = LocalTrack.audio("mic");
            var theirs = LocalTrack.audio("theirs");
            a.pc.addTrack(mic, "s");
            b.pc.addTrack(theirs, "s");
            // a second section keeps the transport once the audio section is stopped
            b.pc.addTransceiver(MediaKind.VIDEO);
            connect(a, b);
            try (var _ = audioWriter(mic); var _ = audioWriter(theirs)) {
                var running = awaitStats(b.pc::getStats, report -> !report.all(InboundRtpStreamStats.class).isEmpty()
                        && !report.all(OutboundRtpStreamStats.class).isEmpty());
                var inbound = inboundAudio(running).id();
                var outbound = outbound(running, MediaKind.AUDIO).id();
                var transceiver = b.pc.getTransceivers().getFirst();
                transceiver.stop();
                var stopping = b.pc.getStats();
                assertTrue(stopping.get(inbound).isPresent(), "inbound-rtp is deleted before the transceiver stopped");
                assertTrue(stopping.get(outbound).isPresent(), "outbound-rtp is deleted before the transceiver stopped");
                negotiate(b, a);
                assertEquals(java.util.Optional.of(TransceiverDirection.STOPPED), transceiver.currentDirection());
                var stopped = b.pc.getStats();
                assertTrue(stopped.get(inbound).isEmpty() && stopped.get(outbound).isEmpty(),
                        "the objects of a stopped transceiver are deleted");
            }
        }
    }

    @Test
    @DisplayName("a renegotiation that only changes the codecs continues the inbound, remote outbound and playout counters")
    void inboundAcrossCodecChange() throws Exception {
        try (var a = peer(); var b = peer()) {
            var mic = LocalTrack.audio("mic");
            a.pc.addTrack(mic, "s");
            connect(a, b);
            try (var _ = audioWriter(mic)) {
                var first = awaitStats(b.pc::getStats, report -> report.all(InboundRtpStreamStats.class).stream()
                        .anyMatch(stats -> stats.packetsReceived() >= 50)
                        && !report.all(RemoteOutboundRtpStreamStats.class).isEmpty());
                var before = inboundAudio(first);
                var playoutBefore = first.all(AudioPlayoutStats.class).getFirst();
                var remoteBefore = first.all(RemoteOutboundRtpStreamStats.class).getFirst();
                // G.722 leaves the list: only the codecs change, the source keeps its SSRC
                a.pc.getTransceivers().getFirst().setCodecPreferences(List.of(Codec.opus(), Codec.pcmu(),
                        Codec.pcma()));
                negotiate(a, b);
                var report = b.pc.getStats();
                var after = inboundAudio(report);
                assertEquals(before.id(), after.id());
                assertEquals(before.ssrc(), after.ssrc());
                assertTrue(after.packetsReceived() >= before.packetsReceived(),
                        "packetsReceived went from " + before.packetsReceived() + " to " + after.packetsReceived());
                assertTrue(after.bytesReceived() >= before.bytesReceived(),
                        "bytesReceived went from " + before.bytesReceived() + " to " + after.bytesReceived());
                assertTrue(after.jitterBufferEmittedCount() >= before.jitterBufferEmittedCount(),
                        "jitterBufferEmittedCount went from " + before.jitterBufferEmittedCount() + " to "
                                + after.jitterBufferEmittedCount());
                var playoutAfter = report.all(AudioPlayoutStats.class).getFirst();
                assertTrue(playoutAfter.totalSamplesCount() >= playoutBefore.totalSamplesCount(),
                        "totalSamplesCount went from " + playoutBefore.totalSamplesCount() + " to "
                                + playoutAfter.totalSamplesCount());
                var remoteAfter = report.all(RemoteOutboundRtpStreamStats.class);
                assertEquals(1, remoteAfter.size(), "the remote outbound object stays: " + remoteAfter);
                assertEquals(remoteBefore.id(), remoteAfter.getFirst().id());
                assertTrue(remoteAfter.getFirst().reportsSent() >= remoteBefore.reportsSent());
                // the playout keeps going: the counters keep growing on the same buffer
                var later = awaitStats(b.pc::getStats, next -> inboundAudio(next).jitterBufferEmittedCount()
                        > after.jitterBufferEmittedCount());
                assertTrue(inboundAudio(later).jitterBufferEmittedCount() > after.jitterBufferEmittedCount());
            }
        }
    }

    @Test
    @DisplayName("a renegotiation that only changes the video codecs continues the inbound frame counters")
    void videoInboundAcrossCodecChange() throws Exception {
        try (var a = peer(); var b = peer()) {
            var cam = LocalTrack.video("cam");
            a.pc.addTrack(cam, List.of());
            connect(a, b);
            try (var _ = videoWriter(cam, 1000, List.of())) {
                var first = awaitStats(b.pc::getStats, report -> report.all(InboundRtpStreamStats.class).stream()
                        .anyMatch(stats -> stats.framesReceived().orElse(0) >= 20));
                var before = first.all(InboundRtpStreamStats.class).getFirst();
                var transceiver = a.pc.getTransceivers().getFirst();
                transceiver.setCodecPreferences(a.pc.getCapabilities(MediaKind.VIDEO).codecs().stream()
                        .filter(codec -> !codec.name().equalsIgnoreCase("AV1")).toList());
                negotiate(a, b);
                var after = b.pc.getStats().all(InboundRtpStreamStats.class).getFirst();
                assertEquals(before.id(), after.id());
                assertTrue(after.packetsReceived() >= before.packetsReceived());
                assertTrue(after.framesReceived().orElse(0) >= before.framesReceived().orElse(0),
                        "framesReceived went from " + before.framesReceived() + " to " + after.framesReceived());
                var later = awaitStats(b.pc::getStats, report -> report.all(InboundRtpStreamStats.class).getFirst()
                        .framesReceived().orElse(0) > after.framesReceived().orElse(0) + 5);
                assertTrue(later.all(InboundRtpStreamStats.class).getFirst().framesReceived().orElse(0)
                        > after.framesReceived().orElse(0) + 5, "frames keep arriving after the change");
            }
        }
    }

    @Test
    @DisplayName("a sender that switches audio codec through setParameters keeps every inbound and playout counter growing")
    void inboundAcrossAudioCodecSwitch() throws Exception {
        try (var a = peer(); var b = peer()) {
            var mic = LocalTrack.audio("mic");
            var sender = a.pc.addTrack(mic, "s");
            connect(a, b);
            try (var _ = audioWriter(mic)) {
                var first = awaitStats(b.pc::getStats, report -> report.all(InboundRtpStreamStats.class).stream()
                        .anyMatch(stats -> stats.packetsReceived() >= 50 && stats.totalSamplesReceived().orElse(0) > 0));
                var reports = new java.util.ArrayList<StatsReport>(List.of(first));
                for (var mime : List.of("audio/PCMU", "audio/opus")) {
                    switchCodec(sender, mime);
                    var switchedAt = inboundAudio(reports.getLast()).packetsReceived();
                    var last = awaitStats(b.pc::getStats, report -> {
                        reports.add(report);
                        return inboundAudio(report).packetsReceived() > switchedAt + 50;
                    });
                    assertTrue(inboundAudio(last).packetsReceived() > switchedAt + 50, "the stream stalled");
                }
                for (var index = 1; index < reports.size(); index++) {
                    var before = reports.get(index - 1);
                    var after = reports.get(index);
                    assertEquals(inboundAudio(before).id(), inboundAudio(after).id());
                    assertEquals(inboundAudio(before).ssrc(), inboundAudio(after).ssrc());
                    assertCountersGrow(inboundAudio(before), inboundAudio(after));
                    assertCountersGrow(before.all(AudioPlayoutStats.class).getFirst(),
                            after.all(AudioPlayoutStats.class).getFirst());
                }
            }
        }
    }

    @Test
    @DisplayName("a sender that switches video codec through setParameters keeps every inbound counter growing")
    void inboundAcrossVideoCodecSwitch() throws Exception {
        try (var a = peer(); var b = peer()) {
            var cam = LocalTrack.video("cam");
            var sender = a.pc.addTrack(cam, List.of());
            connect(a, b);
            try (var _ = videoWriter(cam, 1000, List.of())) {
                var first = awaitStats(b.pc::getStats, report -> report.all(InboundRtpStreamStats.class).stream()
                        .anyMatch(stats -> stats.framesReceived().orElse(0) >= 30));
                var reports = new java.util.ArrayList<StatsReport>(List.of(first));
                for (var mime : List.of("video/VP9", "video/VP8")) {
                    switchCodec(sender, mime);
                    var switchedAt = reports.getLast().all(InboundRtpStreamStats.class).getFirst().framesReceived()
                            .orElse(0);
                    var last = awaitStats(b.pc::getStats, report -> {
                        reports.add(report);
                        return report.all(InboundRtpStreamStats.class).getFirst().framesReceived().orElse(0)
                                > switchedAt + 30;
                    });
                    assertTrue(last.all(InboundRtpStreamStats.class).getFirst().framesReceived().orElse(0)
                            > switchedAt + 30, "the stream stalled");
                }
                for (var index = 1; index < reports.size(); index++) {
                    var before = reports.get(index - 1).all(InboundRtpStreamStats.class).getFirst();
                    var after = reports.get(index).all(InboundRtpStreamStats.class).getFirst();
                    assertEquals(before.id(), after.id());
                    assertCountersGrow(before, after);
                }
            }
        }
    }

    /// Makes `sender` send `mime` from now on, the per-encoding codec switch of webrtc-pc `setParameters`.
    private static void switchCodec(com.github.auties00.parley.peer.RtpSender sender, String mime) {
        var parameters = sender.getParameters();
        var codec = parameters.codecs().stream().map(com.github.auties00.parley.media.RtpCodecParameters::codec)
                .filter(candidate -> candidate.mimeType().equalsIgnoreCase(mime)).findFirst().orElseThrow();
        sender.setParameters(parameters.withEncodings(parameters.encodings().stream()
                .map(encoding -> encoding.withCodec(codec)).toList()));
    }

    /// The components of the statistics objects that are gauges or identifiers, which may go down.
    private static final java.util.Set<String> NOT_CUMULATIVE = java.util.Set.of("ssrc", "jitter", "packetsLost",
            "frameWidth", "frameHeight", "framesPerSecond", "audioLevel", "rtxSsrc", "fecSsrc");

    /// Fails unless no cumulative counter of `after`, a later object with the id of `before`, is below its value in
    /// `before`, as webrtc-stats requires for the lifetime of a statistics object.
    private static void assertCountersGrow(Record before, Record after) throws Exception {
        for (var component : before.getClass().getRecordComponents()) {
            if (NOT_CUMULATIVE.contains(component.getName())) {
                continue;
            }
            var earlier = component.getAccessor().invoke(before);
            var later = component.getAccessor().invoke(after);
            var decreased = switch (earlier) {
                case Long value -> (Long) later < value;
                case Double value -> (Double) later < value - 1e-9;
                case java.util.OptionalLong value -> value.isPresent()
                        && ((java.util.OptionalLong) later).orElse(Long.MIN_VALUE) < value.getAsLong();
                case java.util.OptionalDouble value -> value.isPresent()
                        && ((java.util.OptionalDouble) later).orElse(Double.NEGATIVE_INFINITY) < value.getAsDouble() - 1e-9;
                default -> false;
            };
            assertTrue(!decreased, before.getClass().getSimpleName() + " " + component.getName() + " went from "
                    + earlier + " to " + later);
        }
    }

    @Test
    @DisplayName("an ICE restart gives the new generation's candidates and pairs new ids, the counters of every id grow")
    void pairsAcrossIceRestart() throws Exception {
        try (var a = peer(); var b = peer()) {
            var mic = LocalTrack.audio("mic");
            a.pc.addTrack(mic, "s");
            connect(a, b);
            try (var _ = audioWriter(mic)) {
                awaitStats(a.pc::getStats, report -> report.all(IceCandidatePairStats.class).stream()
                        .anyMatch(stats -> stats.packetsSent() >= 20));
                var before = a.pc.getStats();
                assertUniqueIds(before);
                a.pc.restartIce();
                negotiate(a, b);
                var after = awaitStats(a.pc::getStats, report -> report.all(IceCandidatePairStats.class).stream()
                        .anyMatch(stats -> before.all(IceCandidatePairStats.class).stream()
                                .noneMatch(old -> old.id().equals(stats.id())) && stats.packetsSent() >= 10));
                assertUniqueIds(after);
                assertPairsGrow(before, after);
                var newPairs = after.all(IceCandidatePairStats.class).stream()
                        .filter(stats -> before.all(IceCandidatePairStats.class).stream()
                                .noneMatch(old -> old.id().equals(stats.id())))
                        .toList();
                assertTrue(newPairs.stream().anyMatch(stats -> stats.packetsSent() >= 10),
                        "the new generation's pairs report under new ids: " + newPairs);
            }
        }
    }

    @Test
    @DisplayName("rolling back an offer that restarts ICE keeps the connection and the pair counters of every id")
    void pairsAcrossRestartRollback() throws Exception {
        try (var a = peer(); var b = peer()) {
            // a few data channel messages, so the pairs count a handful of packets each a new pair would not reach
            var channel = a.pc.createDataChannel("c");
            connect(a, b);
            PeerConnectionScenariosTest.assertDataFlows(a, b, channel);
            var remote = b.await(PeerConnectionEvent.RemoteDataChannel.class, event -> true).channel();
            for (var index = 0; index < 10; index++) {
                channel.send("m" + index);
                remote.receive(Loopback.TIMEOUT).orElseThrow();
            }
            var before = a.pc.getStats();
            a.pc.restartIce();
            a.pc.setLocalDescription(a.pc.createOffer());
            // let the restarted generation gather and form its pairs before it is rolled back
            Thread.sleep(300);
            a.pc.setLocalDescription(JsepDescription.rollback());
            var previous = before;
            for (var sample = 0; sample < 6; sample++) {
                Thread.sleep(500);
                channel.send("after" + sample);
                remote.receive(Loopback.TIMEOUT).orElseThrow();
                var after = a.pc.getStats();
                assertUniqueIds(after);
                assertPairsGrow(previous, after);
                previous = after;
            }
            assertEquals(PeerConnectionState.CONNECTED, a.pc.connectionState());
        }
    }

    /// Fails unless every statistics object of `report` has an id of its own.
    private static void assertUniqueIds(StatsReport report) {
        var ids = new HashSet<String>();
        for (var stats : report.all(RtcStats.class)) {
            assertTrue(ids.add(stats.id()), "two objects share the id " + stats.id());
        }
    }

    /// Fails unless every candidate pair `after` shares an id with in `before` has counters no lower than before.
    private static void assertPairsGrow(StatsReport before, StatsReport after) {
        Map<String, IceCandidatePairStats> earlier = before.all(IceCandidatePairStats.class).stream()
                .collect(Collectors.toMap(IceCandidatePairStats::id, stats -> stats));
        for (var stats : after.all(IceCandidatePairStats.class)) {
            var old = earlier.get(stats.id());
            if (old == null) {
                continue;
            }
            assertTrue(stats.packetsSent() >= old.packetsSent() && stats.bytesSent() >= old.bytesSent()
                            && stats.packetsReceived() >= old.packetsReceived()
                            && stats.requestsSent() >= old.requestsSent()
                            && stats.responsesReceived() >= old.responsesReceived(),
                    stats.id() + " went from " + old + " to " + stats);
        }
    }

    /// {@return the seconds a stream spent under every quality limitation reason}
    private static double total(OutboundRtpStreamStats stats) {
        return stats.qualityLimitationDurations().values().stream().mapToDouble(Double::doubleValue).sum();
    }
}
