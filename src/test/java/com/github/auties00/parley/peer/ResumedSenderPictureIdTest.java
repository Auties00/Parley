package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A video sender put on hold (its direction renegotiated to `recvonly`) and resumed keeps its SSRC and continues the
/// sequence numbers of its stream, so the peer sees one RTP stream. RFC 7741 section 4.2 makes the VP8 picture id of
/// such a stream "a running index of the frames, which MAY start at a random value, MUST increase by 1 for each
/// subsequent frame": the frames the encoder wrote during the hold were never packetized, so the first picture sent
/// after the resume must carry the id after the last one sent before it, as it does when a renegotiation keeps the
/// stream sending.
@DisplayName("VP8 picture ids across a hold and resume")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class ResumedSenderPictureIdTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    /// One received VP8 packet.
    private record Seen(long ssrc, int sequence, int pictureId) {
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

    /// {@return the 15-bit (or 7-bit) picture id of a VP8 payload descriptor (RFC 7741 section 4.2), or `-1` when it
    /// carries none}
    private static int pictureId(ByteBuffer payload) {
        var offset = payload.position();
        var first = payload.get(offset) & 0xFF;
        if ((first & 0x80) == 0) {
            return -1;
        }
        var extension = payload.get(offset + 1) & 0xFF;
        if ((extension & 0x80) == 0) {
            return -1;
        }
        var high = payload.get(offset + 2) & 0xFF;
        return (high & 0x80) != 0 ? (high & 0x7F) << 8 | payload.get(offset + 3) & 0xFF : high;
    }

    @Test
    @DisplayName("the first picture after the resume carries the id after the last one before the hold")
    void resume() throws Exception {
        var camera = LocalTrack.video("cam");
        var stop = new AtomicBoolean();
        var writer = Thread.ofVirtual().start(() -> {
            var payload = new byte[1000];
            for (var index = 0; !stop.get(); index++) {
                var frame = payload.clone();
                // a key frame every 10 frames, so the resumed stream starts on one whether or not one is asked for
                frame[0] = (byte) (index % 10 == 0 ? 0x10 : 0x11);
                camera.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(frame), index * 3000L,
                        index % 10 == 0));
                try {
                    Thread.sleep(33);
                } catch (InterruptedException exception) {
                    return;
                }
            }
        });
        var a = peer(RemoteTrackMode.JITTER_BUFFERED);
        var b = peer(RemoteTrackMode.RAW_PACKETS);
        var seen = new CopyOnWriteArrayList<Seen>();
        try {
            var sender = a.addTrack(camera, "s");
            negotiate(a, b);
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            assertEquals("video/VP8", sender.getParameters().codecs().getFirst().codec().mimeType());
            var remote = b.getReceivers().getFirst().track();
            Thread.ofVirtual().start(() -> {
                try (var packets = remote.packets()) {
                    for (var packet : packets) {
                        if (packet.media()) {
                            seen.add(new Seen(packet.packet().ssrc(), packet.packet().sequence(),
                                    pictureId(packet.packet().payload())));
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
            var numbers = (first.sequence() - last.sequence()) & 0xFFFF;
            assertTrue(numbers >= 1 && numbers <= 1000, "the resumed stream continues its sequence numbers: "
                    + last.sequence() + " -> " + first.sequence());
            assertTrue(last.pictureId() >= 0 && first.pictureId() >= 0, "VP8 packets carry picture ids");
            assertEquals(1, (first.pictureId() - last.pictureId()) & 0x7FFF,
                    "the picture id jumps from " + last.pictureId() + " to " + first.pictureId() + " on SSRC "
                            + first.ssrc() + " while the sequence numbers go on " + last.sequence() + " -> "
                            + first.sequence());
        } finally {
            stop.set(true);
            a.close();
            b.close();
            writer.join(2000);
        }
    }
}
