package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.rtp.session.FrameTransform;
import com.github.auties00.parley.stats.InboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Arrays;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The in-place [FrameTransform] of a sender and a receiver is handed to the RTP streams and jitter buffers under
/// them: frames written on one connection reach the other connection's track opened, while the receiving side's
/// encoded transform, which runs after it, sees only opened frames and the packets on the wire carry the sealed bytes.
@DisplayName("in-place frame transforms on senders and receivers")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class FrameTransformDelegationTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    /// The two bytes the sealing transform writes after the bytes it keeps in the clear.
    private static final short MAGIC = (short) 0xC1DF;

    /// The VP8 key frame the video test writes: the three-byte frame tag (a key frame, shown, a first partition of
    /// six bytes), the start code and the 320x240 picture size, then six opaque bytes.
    private static final byte[] VP8_KEY_FRAME = {(byte) 0xD0, 0x00, 0x00, (byte) 0x9D, 0x01, 0x2A, 0x40, 0x01,
            (byte) 0xF0, 0x00, 1, 2, 3, 4, 5, 6};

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

    /// {@return the bytes at the start of a frame of `kind` the payload format reads, which a transform keeps in the
    /// clear: none of an audio frame, the first ten of a VP8 key frame, which carry its picture size, and the first
    /// byte of any other VP8 frame}
    ///
    /// @param length the length of the frame before it was sealed
    private static int clearBytes(MediaKind kind, ByteBuffer buffer, int offset, int length) {
        if (kind == MediaKind.AUDIO) {
            return 0;
        }
        return Math.min(length, (buffer.get(offset) & 0x01) == 0 ? 10 : 1);
    }

    /// Keeps the bytes a payload format reads in the clear, writes the magic after them and inverts the rest, as the
    /// frame transform contract asks of a transform of a video stream.
    private static final class Seal implements FrameTransform {
        private final MediaKind kind;

        Seal(MediaKind kind) {
            this.kind = kind;
        }

        @Override
        public int headroom() {
            return 2;
        }

        @Override
        public long transform(long ssrc, long rtpTimestamp, ByteBuffer buffer, int offset, int length) {
            var clear = clearBytes(kind, buffer, offset, length);
            for (var index = 0; index < clear; index++) {
                buffer.put(offset - 2 + index, buffer.get(offset + index));
            }
            buffer.putShort(offset - 2 + clear, MAGIC);
            for (var index = offset + clear; index < offset + length; index++) {
                buffer.put(index, (byte) ~buffer.get(index));
            }
            return FrameTransform.range(offset - 2, length + 2);
        }
    }

    /// Opens what [Seal] sealed and drops anything else, counting what it opened.
    private static final class Open implements FrameTransform {
        final AtomicInteger opened = new AtomicInteger();
        final AtomicInteger dropped = new AtomicInteger();
        private final MediaKind kind;

        Open(MediaKind kind) {
            this.kind = kind;
        }

        @Override
        public long transform(long ssrc, long rtpTimestamp, ByteBuffer buffer, int offset, int length) {
            var clear = length < 2 ? 0 : clearBytes(kind, buffer, offset, length - 2);
            if (length < clear + 2 || buffer.getShort(offset + clear) != MAGIC) {
                dropped.incrementAndGet();
                return DROP;
            }
            for (var index = clear - 1; index >= 0; index--) {
                buffer.put(offset + 2 + index, buffer.get(offset + index));
            }
            for (var index = offset + 2 + clear; index < offset + length; index++) {
                buffer.put(index, (byte) ~buffer.get(index));
            }
            opened.incrementAndGet();
            return FrameTransform.range(offset + 2, length - 2);
        }
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = MediaKind.class, names = {"AUDIO", "VIDEO"})
    @DisplayName("seals what the sender writes and opens it before the receiver's track")
    void delegates(MediaKind kind) throws Exception {
        try (var a = peer(); var b = peer()) {
            var track = kind == MediaKind.VIDEO ? LocalTrack.video("cam") : LocalTrack.audio("mic");
            var sender = a.addTrack(track, "s");
            var seal = new Seal(kind);
            sender.setFrameTransform(seal);
            assertSame(seal, sender.frameTransform());
            negotiate(a, b);
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var receiver = b.getReceivers().stream().filter(candidate -> candidate.track().kind() == kind)
                    .findFirst().orElseThrow();
            var open = new Open(kind);
            receiver.setFrameTransform(open);
            var seen = new ConcurrentLinkedQueue<byte[]>();
            receiver.setTransform((frame, output) -> {
                var bytes = new byte[frame.size()];
                frame.data().get(bytes);
                seen.add(bytes);
                output.accept(frame);
            });
            // An Opus packet of one 20 ms frame, and a VP8 key frame
            var written = kind == MediaKind.VIDEO ? VP8_KEY_FRAME : new byte[]{(byte) 0xF8, 7, 7, 7};
            var stop = new AtomicBoolean();
            var writer = Thread.ofVirtual().start(() -> {
                for (var index = 0; !stop.get(); index++) {
                    var frame = kind == MediaKind.VIDEO
                            ? EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(written), (index * 3000L) & 0xFFFF_FFFFL,
                            true)
                            : EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(written), (index * 960L) & 0xFFFF_FFFFL,
                            true);
                    try {
                        track.write(frame);
                        Thread.sleep(20);
                    } catch (Exception ended) {
                        return;
                    }
                }
            });
            try {
                var deadline = System.nanoTime() + TIMEOUT.toNanos();
                while (seen.size() < 20 && System.nanoTime() < deadline) {
                    Thread.sleep(20);
                }
                assertTrue(seen.size() >= 20, "frames delivered: " + seen.size() + ", opened " + open.opened.get()
                        + ", dropped " + open.dropped.get() + ", packets " + packetsReceived(b, kind));
                for (var bytes : seen) {
                    assertEquals(Arrays.toString(written), Arrays.toString(bytes));
                }
                assertTrue(open.opened.get() >= seen.size());
            } finally {
                stop.set(true);
                writer.join();
                track.close();
            }
        }
    }

    private static long packetsReceived(PeerConnection pc, MediaKind kind) {
        return pc.getStats().stream(InboundRtpStreamStats.class).filter(stats -> stats.kind() == kind)
                .mapToLong(InboundRtpStreamStats::packetsReceived).sum();
    }
}
