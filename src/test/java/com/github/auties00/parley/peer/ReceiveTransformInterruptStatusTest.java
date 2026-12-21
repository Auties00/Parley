package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.stats.InboundRtpStreamStats;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// A receive [EncodedTransform] runs on the thread that hands the remote track its frames, the delivery loop of the
/// track's jitter buffer. A transform that leaves that thread's interrupt status set (a call that restores it after
/// catching an `InterruptedException`, as the idiom goes) must not end the delivery: the library never interrupts the
/// loop, which stops only when the stream ends, so an interrupt status there is the transform's. Otherwise the remote
/// track silently delivers nothing more for the rest of the call, while packets keep arriving and the connection
/// stays connected.
@DisplayName("remote track delivery after a receive transform leaves its interrupt status set")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class ReceiveTransformInterruptStatusTest {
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

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = MediaKind.class, names = {"VIDEO", "AUDIO"})
    @DisplayName("the track keeps receiving frames after the transform set the interrupt status once")
    void deliveryContinues(MediaKind kind) throws Exception {
        try (var a = peer(); var b = peer()) {
            var track = kind == MediaKind.VIDEO ? LocalTrack.video("cam") : LocalTrack.audio("mic");
            a.addTrack(track, "s");
            negotiate(a, b);
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var receiver = b.getReceivers().stream().filter(candidate -> candidate.track().kind() == kind)
                    .findFirst().orElseThrow();
            var transformed = new AtomicInteger();
            var interruptedOnce = new AtomicBoolean();
            receiver.setTransform((frame, output) -> {
                transformed.incrementAndGet();
                output.accept(frame);
                if (interruptedOnce.compareAndSet(false, true)) {
                    // the transform restores an interrupt status it observed, leaving it set on the delivery thread
                    Thread.currentThread().interrupt();
                }
            });
            var stop = new AtomicBoolean();
            var writer = Thread.ofVirtual().start(() -> {
                for (var index = 0; !stop.get(); index++) {
                    var frame = kind == MediaKind.VIDEO
                            ? EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(new byte[]{0x10, 1, 2, 3}),
                            (index * 3000L) & 0xFFFF_FFFFL, true)
                            : EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(new byte[]{1, 2, 3, 4}),
                            (index * 960L) & 0xFFFF_FFFFL, false);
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
                while (!interruptedOnce.get() && System.nanoTime() < deadline) {
                    Thread.sleep(20);
                }
                assertTrue(interruptedOnce.get(), "no frame reached the transform");
                var afterInterrupt = transformed.get();
                var packetsBefore = packetsReceived(b, kind);
                Thread.sleep(2000);
                var packetsAfter = packetsReceived(b, kind);
                var later = transformed.get() - afterInterrupt;
                assertTrue(packetsAfter - packetsBefore > 20, "the media stopped arriving: " + packetsBefore + " -> "
                        + packetsAfter);
                assertTrue(later > 10, "the track delivered " + later + " frames in the 2 s after the transform set "
                        + "its interrupt status, while " + (packetsAfter - packetsBefore) + " packets arrived");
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
