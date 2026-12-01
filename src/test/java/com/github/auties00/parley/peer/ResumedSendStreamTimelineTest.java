package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A sender put on hold (its direction renegotiated to `recvonly`) and resumed keeps its SSRC and continues the
/// sequence numbers of its stream, so the peer sees one RTP stream. Its RTP timestamps must go on with it: RFC 3550
/// section 5.1 derives them from a clock that increments monotonically and linearly, and `RtpTimeline` promises a
/// stream "whose timestamps keep moving forward instead of a jump back on the same SSRC". The first packet after
/// the resume must therefore be stamped after the last one before the hold, by about the time the hold lasted.
@DisplayName("RTP timestamps across a hold and resume")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class ResumedSendStreamTimelineTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    /// One received RTP packet.
    private record Seen(long ssrc, int sequence, long timestamp, long nanos) {
    }

    private static PeerConnection peer(RemoteTrackMode mode) {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .remoteTrackMode(mode)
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

    private static void awaitSize(List<?> list, int size) throws InterruptedException {
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (list.size() < size) {
            assertTrue(System.nanoTime() < deadline, "only " + list.size() + " of " + size + " packets arrived");
            Thread.sleep(10);
        }
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(MediaKind.class)
    @DisplayName("the stream resumed on the same SSRC continues its timestamps")
    void resume(MediaKind kind) throws Exception {
        var clockRate = kind == MediaKind.AUDIO ? 48_000 : 90_000;
        var step = kind == MediaKind.AUDIO ? 960 : 3000;
        LocalEncodedTrack track = kind == MediaKind.AUDIO ? LocalTrack.audio("mic") : LocalTrack.video("cam");
        var stop = new AtomicBoolean();
        var writer = Thread.ofVirtual().start(() -> {
            var payload = new byte[kind == MediaKind.AUDIO ? 60 : 1000];
            payload[0] = (byte) (kind == MediaKind.AUDIO ? 0x78 : 0x10);
            // the encoder runs on through the hold, as a capture pipeline does: its timestamps follow the wall clock
            var start = System.nanoTime();
            var interval = 1_000_000_000L * step / clockRate;
            for (var index = 0L; !stop.get(); index++) {
                track.write(EncodedFrame.of(kind, ByteBuffer.wrap(payload.clone()), index * step & 0xFFFF_FFFFL, true));
                var wait = start + (index + 1) * interval - System.nanoTime();
                try {
                    if (wait > 0) {
                        Thread.sleep(Duration.ofNanos(wait));
                    }
                } catch (InterruptedException exception) {
                    return;
                }
            }
        });
        var a = peer(RemoteTrackMode.JITTER_BUFFERED);
        var b = peer(RemoteTrackMode.RAW_PACKETS);
        var seen = new CopyOnWriteArrayList<Seen>();
        try {
            a.addTrack(track, "s");
            negotiate(a, b);
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var remote = b.getReceivers().getFirst().track();
            Thread.ofVirtual().start(() -> {
                try (var packets = remote.packets()) {
                    for (var packet : packets) {
                        if (packet.media()) {
                            seen.add(new Seen(packet.packet().ssrc(), packet.packet().sequence(),
                                    packet.packet().timestamp(), System.nanoTime()));
                        }
                    }
                }
            });
            awaitSize(seen, 30);

            var transceiver = a.getTransceivers().getFirst();
            transceiver.setDirection(TransceiverDirection.RECVONLY);
            negotiate(a, b);
            Thread.sleep(500);
            var held = seen.size();
            var last = seen.getLast();

            transceiver.setDirection(TransceiverDirection.SENDRECV);
            negotiate(a, b);
            awaitSize(seen, held + 10);
            var first = seen.get(held);

            assertEquals(last.ssrc(), first.ssrc(), "the resumed stream keeps its SSRC");
            // FEC and the padding of the bandwidth probe after the resume take numbers of the stream too, so the next
            // media packet is some numbers on (up to about 60 in loopback runs), never a restart elsewhere
            var numbers = (first.sequence() - last.sequence()) & 0xFFFF;
            assertTrue(numbers >= 1 && numbers <= 1000, "the resumed stream continues its sequence numbers: "
                    + last.sequence() + " -> " + first.sequence());
            var elapsedTicks = (first.nanos() - last.nanos()) * clockRate / 1_000_000_000L;
            var advance = (int) (first.timestamp() - last.timestamp());
            assertTrue(advance > 0 && advance <= elapsedTicks + clockRate,
                    "the hold lasted " + elapsedTicks + " ticks of the " + clockRate + " Hz clock, but the RTP "
                            + "timestamp moved by " + advance + " (" + last.timestamp() + " -> " + first.timestamp()
                            + ") on SSRC " + first.ssrc() + ", sequence " + last.sequence() + " -> "
                            + first.sequence());
        } finally {
            stop.set(true);
            a.close();
            b.close();
            writer.join(2000);
        }
    }
}
