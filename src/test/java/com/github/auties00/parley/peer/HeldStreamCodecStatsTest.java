package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.stats.CodecStats;
import com.github.auties00.parley.stats.InboundRtpStreamStats;
import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import com.github.auties00.parley.stats.RemoteInboundRtpStreamStats;
import com.github.auties00.parley.stats.RemoteOutboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the `codecId` of the RTP stream statistics of a stream on hold, over a live loopback connection: the
/// stream keeps the payload type it last used, and when the renegotiation that put it on hold dropped that payload
/// type the report has no codec object for it, so the stream names none.
@DisplayName("codecId of a stream on hold")
@Timeout(value = 90, unit = TimeUnit.SECONDS)
class HeldStreamCodecStatsTest {
    /// How long a step may take.
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    /// {@return a connection gathering loopback UDP candidates only}
    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    /// Runs one offer/answer exchange with every candidate in the descriptions.
    private static void negotiate(PeerConnection offerer, PeerConnection answerer) throws InterruptedException {
        offerer.setLocalDescription(offerer.createOffer());
        assertTrue(offerer.awaitIceGatheringComplete(TIMEOUT));
        answerer.setRemoteDescription(offerer.localDescription().orElseThrow());
        answerer.setLocalDescription(answerer.createAnswer());
        assertTrue(answerer.awaitIceGatheringComplete(TIMEOUT));
        offerer.setRemoteDescription(answerer.localDescription().orElseThrow());
    }

    /// {@return the `codecId` members of the RTP stream objects of `pc` that name no object of its report}
    private static List<String> dangling(PeerConnection pc) {
        var report = pc.getStats();
        var ids = new HashSet<String>();
        report.forEach(stats -> ids.add(stats.id()));
        var references = new ArrayList<String>();
        report.all(OutboundRtpStreamStats.class).forEach(stats -> reference(references, stats.id(), stats.codecId()));
        report.all(InboundRtpStreamStats.class).forEach(stats -> reference(references, stats.id(), stats.codecId()));
        report.all(RemoteInboundRtpStreamStats.class)
                .forEach(stats -> reference(references, stats.id(), stats.codecId()));
        report.all(RemoteOutboundRtpStreamStats.class)
                .forEach(stats -> reference(references, stats.id(), stats.codecId()));
        references.removeIf(reference -> ids.contains(reference.substring(reference.indexOf("->") + 2)));
        return references;
    }

    /// Adds `owner->codecId` to `references` when the codec id is present.
    private static void reference(List<String> references, String owner, Optional<String> codecId) {
        codecId.ifPresent(id -> references.add(owner + "->" + id));
    }

    @Test
    @DisplayName("names no codec once a renegotiation dropped the payload type the stream last used")
    void droppedPayloadType() throws Exception {
        try (var a = peer(); var b = peer()) {
            var microphone = LocalTrack.audio("mic");
            var reply = LocalTrack.audio("reply");
            var transceiver = a.addTransceiver(microphone);
            negotiate(a, b);
            var answering = b.getTransceivers().getFirst();
            answering.sender().replaceTrack(reply);
            answering.setDirection(TransceiverDirection.SENDRECV);
            negotiate(b, a);
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            assertTrue(b.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            for (var index = 0; a.getStats().all(InboundRtpStreamStats.class).isEmpty()
                    || b.getStats().all(InboundRtpStreamStats.class).isEmpty(); index++) {
                assertTrue(System.nanoTime() < deadline, "no audio arrived");
                microphone.write(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.allocate(80), index * 960L, false));
                reply.write(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.allocate(80), index * 960L, false));
                Thread.sleep(20);
            }
            assertEquals(List.of(), dangling(a));
            assertEquals(List.of(), dangling(b));
            assertFalse(a.getStats().all(CodecStats.class).isEmpty());
            transceiver.setCodecPreferences(RtpReceiver.getCapabilities(MediaKind.AUDIO).codecs().stream()
                    .filter(codec -> codec.mimeType().equalsIgnoreCase("audio/G722")).toList());
            transceiver.setDirection(TransceiverDirection.INACTIVE);
            negotiate(a, b);
            for (var pc : List.of(a, b)) {
                assertFalse(pc.getStats().all(OutboundRtpStreamStats.class).isEmpty(), "a held stream is reported");
                assertFalse(pc.getStats().all(InboundRtpStreamStats.class).isEmpty(), "a held stream is reported");
                assertEquals(List.of(), dangling(pc), "codec objects: " + pc.getStats().all(CodecStats.class)
                        .stream().map(CodecStats::id).toList());
            }
        }
    }
}
