package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.stats.IceCandidatePairStats;
import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.OptionalLong;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the encoder target of a sending track: the congestion controller's target counts the RTP headers and
/// extensions, retransmissions and FEC of every packet, so the encoder is told only the share its frames take.
@DisplayName("encoder target overhead")
class EncoderTargetOverheadTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    /// {@return a connection gathering loopback UDP candidates only}
    private static PeerConnection loopback() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    @Test
    @DisplayName("tells an audio encoder its estimate less the RTP overhead, assumed first, then measured, the one "
            + "value the target event, the accessor and the outbound-rtp target carry")
    void audioOverhead() throws Exception {
        try (var a = loopback(); var b = loopback()) {
            var track = LocalTrack.audio("mic");
            var trackEvents = track.events();
            // a cap above the estimate: without one an Opus encoding is told 32 kbit/s per channel, not its share
            var sender = a.addTrack(track);
            var parameters = sender.getParameters();
            sender.setParameters(parameters.withEncodings(List.of(
                    parameters.encodings().getFirst().withMaxBitrate(10_000_000))));
            a.setLocalDescription(a.createOffer());
            assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
            b.setRemoteDescription(a.localDescription().orElseThrow());
            b.setLocalDescription(b.createAnswer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            a.setRemoteDescription(b.localDescription().orElseThrow());
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (!track.isSending() && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            var frame = 0;
            while (track.targetBitrate().isEmpty() && System.nanoTime() < deadline) {
                track.write(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.allocate(40), frame++ * 960L, false));
                Thread.sleep(20);
            }
            // before any packet, a 20 ms packet of the start rate's payload and 32 bytes of RTP overhead
            var assumed = track.targetBitrate().orElseThrow();
            var estimate = outgoing(a);
            assertTrue(assumed < estimate * 0.98 && assumed > estimate * 0.9,
                    "assumed target " + assumed + " for an estimate of " + estimate);
            // 40-byte frames every 20 ms: the RTP overhead takes a large share of what the stream sends
            var start = System.nanoTime();
            for (var index = 0; index < 150; index++) {
                track.write(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.allocate(40), (frame + index) * 960L, false));
                var next = start + (index + 1) * 20_000_000L;
                var wait = next - System.nanoTime();
                if (wait > 0) {
                    Thread.sleep(Duration.ofNanos(wait));
                }
            }
            var measured = 0.0;
            for (var attempt = 0; attempt < 50; attempt++) {
                measured = track.targetBitrate().orElseThrow() / outgoing(a);
                if (measured < 0.8) {
                    break;
                }
                Thread.sleep(50);
            }
            assertTrue(measured < 0.8 && measured >= 0.3, "share told to the encoder " + measured);
            // The event an encoder follows carries the accessor's payload-only target, as the statistic does
            var matched = false;
            var last = OptionalLong.empty();
            for (var attempt = 0; attempt < 100 && !matched; attempt++) {
                for (var event = trackEvents.next(Duration.ZERO); event.isPresent();
                     event = trackEvents.next(Duration.ZERO)) {
                    if (event.get() instanceof LocalTrackEvent.TargetBitrateChanged(var rid, var bitsPerSecond)) {
                        assertTrue(rid.isEmpty());
                        last = OptionalLong.of(bitsPerSecond);
                    }
                }
                var target = track.targetBitrate();
                var reported = a.getStats().all(OutboundRtpStreamStats.class).getFirst().targetBitrate();
                matched = last.equals(target) && reported.equals(target) && target.equals(track.targetBitrate());
                if (!matched) {
                    Thread.sleep(20);
                }
            }
            assertTrue(matched, "event " + last + ", accessor " + track.targetBitrate());
            assertTrue(last.getAsLong() < outgoing(a), "the event's target leaves the RTP overhead out");
            trackEvents.close();
        }
    }

    /// {@return the send estimate of the selected candidate pair, in bits per second}
    private static double outgoing(PeerConnection pc) {
        return pc.getStats().all(IceCandidatePairStats.class).stream()
                .filter(pair -> pair.availableOutgoingBitrate().isPresent())
                .mapToDouble(pair -> pair.availableOutgoingBitrate().getAsDouble()).findFirst().orElseThrow();
    }
}
