package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.stats.RemoteOutboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Optional;
import java.util.OptionalDouble;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// webrtc-stats `RTCRemoteOutboundRtpStreamStats.roundTripTime` "MUST NOT exist if the latest SR does not contain the
/// DLRR report block". A receive-only side sends RTCP XR receiver reference times, which the sender answers with DLRR
/// blocks next to its sender reports; once the receiver sends media too, its reports are sender reports without a
/// receiver reference time, so the peer's sender reports carry no DLRR any more, yet the remote-outbound-rtp object
/// keeps the last round trip.
@DisplayName("remote-outbound-rtp round trip once the peer's sender reports carry no DLRR")
@Timeout(value = 90, unit = TimeUnit.SECONDS)
class RemoteOutboundRoundTripWithoutDlrrTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    private static void negotiate(PeerConnection offerer, PeerConnection answerer) throws InterruptedException {
        offerer.setLocalDescription(offerer.createOffer());
        assertTrue(offerer.awaitIceGatheringComplete(TIMEOUT));
        answerer.setRemoteDescription(offerer.localDescription().orElseThrow());
        answerer.setLocalDescription(answerer.createAnswer());
        assertTrue(answerer.awaitIceGatheringComplete(TIMEOUT));
        offerer.setRemoteDescription(answerer.localDescription().orElseThrow());
    }

    private static Optional<RemoteOutboundRtpStreamStats> remoteOutbound(PeerConnection pc) {
        return pc.getStats().all(RemoteOutboundRtpStreamStats.class).stream().findFirst();
    }

    @Test
    @DisplayName("is absent while the latest sender report came without DLRR")
    void absentWithoutDlrr() throws Exception {
        try (var a = peer(); var b = peer()) {
            var mic = LocalTrack.audio("mic");
            var theirs = LocalTrack.audio("theirs");
            a.addTransceiver(mic, TransceiverInit.of(TransceiverDirection.SENDRECV));
            negotiate(a, b);
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            assertTrue(b.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var running = new AtomicBoolean(true);
            var writer = Thread.ofPlatform().start(() -> {
                var index = 0L;
                while (running.get()) {
                    var frame = EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(new byte[]{(byte) 0xF8, 1, 2, 3}),
                            index * 960L, true).withCodec(Codec.opus());
                    if (mic.isSending()) {
                        mic.write(frame);
                    }
                    if (theirs.isSending()) {
                        theirs.write(frame);
                    }
                    index++;
                    try {
                        Thread.sleep(20);
                    } catch (InterruptedException exception) {
                        return;
                    }
                }
            });
            try {
                var deadline = System.nanoTime() + TIMEOUT.toNanos();
                while (remoteOutbound(b).flatMap(stats -> Optional.of(stats.roundTripTime()))
                        .filter(OptionalDouble::isPresent).isEmpty() && System.nanoTime() < deadline) {
                    Thread.sleep(100);
                }
                assertTrue(remoteOutbound(b).orElseThrow().roundTripTime().isPresent(),
                        "the receive-only side measures the round trip through DLRR");

                // b sends too: its reports become sender reports, without a receiver reference time
                b.getTransceivers().getFirst().sender().replaceTrack(theirs);
                b.getTransceivers().getFirst().setDirection(TransceiverDirection.SENDRECV);
                negotiate(b, a);
                Thread.sleep(3000);
                var settled = remoteOutbound(b).orElseThrow();
                deadline = System.nanoTime() + TIMEOUT.toNanos();
                RemoteOutboundRtpStreamStats latest;
                do {
                    Thread.sleep(200);
                    latest = remoteOutbound(b).orElseThrow();
                } while (latest.reportsSent() < settled.reportsSent() + 3 && System.nanoTime() < deadline);
                assertTrue(latest.reportsSent() >= settled.reportsSent() + 3, "a's sender reports go on");
                assertEquals(settled.roundTripTimeMeasurements(), latest.roundTripTimeMeasurements(),
                        "no DLRR came with a's last sender reports");
                assertEquals(OptionalDouble.empty(), latest.roundTripTime(),
                        "remote-outbound-rtp roundTripTime after " + (latest.reportsSent() - settled.reportsSent())
                                + " sender reports without DLRR: " + latest);
            } finally {
                running.set(false);
                writer.join();
            }
        }
    }
}
