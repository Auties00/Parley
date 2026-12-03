package com.github.auties00.parley.it;

import com.github.auties00.parley.event.EventStream;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.peer.LocalAudioTrack;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.LocalVideoTrack;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Predicate;

import static com.github.auties00.parley.it.Loopback.connect;
import static com.github.auties00.parley.it.Loopback.peer;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.audioWriter;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.videoWriter;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.writtenTimestamp;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the receive-side encoded transform of a receiver on two connected peers, the hook end-to-end decryption
/// runs in: its output replaces the frame the track delivers, a throw drops that frame alone and is counted, and
/// clearing it delivers the assembled frames again.
@DisplayName("receiver encoded transforms")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class ReceiverTransformTest {
    /// The data the first transform writes in place of every frame's.
    private static final byte[] REPLACED = {1, 2, 3};
    /// The data the transform after the throw writes.
    private static final byte[] AFTER_THROW = {4, 5, 6, 7};

    @ParameterizedTest
    @EnumSource(value = MediaKind.class, names = {"AUDIO", "VIDEO"})
    @DisplayName("delivers the transform's output, drops and counts only the frame it threw on, and stops on clear")
    void transform(MediaKind kind) throws Exception {
        try (var a = peer(); var b = peer()) {
            var track = kind == MediaKind.AUDIO ? LocalTrack.audio("mic") : LocalTrack.video("cam");
            a.pc.addTrack(track, List.of());
            connect(a, b);
            var receiver = b.await(PeerConnectionEvent.Track.class, event -> true).receiver();
            try (var writer = kind == MediaKind.AUDIO ? audioWriter((LocalAudioTrack) track)
                    : videoWriter((LocalVideoTrack) track, 1000, List.of());
                 var frames = receiver.track().frames()) {
                assertTrue(await(frames, frame -> original(kind, frame)), "frames arrive untransformed");
                assertTrue(receiver.transform().isEmpty());
                receiver.setTransform((frame, output) -> output.accept(frame.withData(ByteBuffer.wrap(REPLACED))));
                assertTrue(receiver.transform().isPresent());
                assertTrue(await(frames, frame -> data(frame, REPLACED)), "the transform's output is delivered");
                var thrown = new AtomicLong(-1);
                var passed = ConcurrentHashMap.<Long>newKeySet();
                receiver.setTransform((frame, output) -> {
                    if (thrown.compareAndSet(-1, frame.rtpTimestamp())) {
                        throw new IllegalStateException("cannot decrypt");
                    }
                    if (passed.size() < 5) {
                        passed.add(frame.rtpTimestamp());
                    }
                    output.accept(frame.withData(ByteBuffer.wrap(AFTER_THROW)));
                });
                var delivered = ConcurrentHashMap.<Long>newKeySet();
                assertTrue(await(frames, frame -> {
                    if (data(frame, AFTER_THROW)) {
                        delivered.add(frame.rtpTimestamp());
                    }
                    return passed.size() == 5 && delivered.containsAll(passed);
                }), "the frames after the failed one are delivered: " + passed + " of " + delivered);
                assertEquals(1, receiver.transformFailures());
                assertFalse(delivered.contains(thrown.get()), "the frame the transform threw on is dropped");
                receiver.clearTransform();
                assertTrue(receiver.transform().isEmpty());
                assertTrue(await(frames, frame -> original(kind, frame)), "clearing restores the assembled frames");
                assertEquals(1, receiver.transformFailures());
            }
        }
    }

    /// {@return whether a frame matching `condition` arrives before the timeout}
    private static boolean await(EventStream<EncodedFrame> frames, Predicate<EncodedFrame> condition)
            throws InterruptedException {
        var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
        while (System.nanoTime() < deadline) {
            var frame = frames.next(Duration.ofMillis(200));
            if (frame.isPresent() && condition.test(frame.get())) {
                return true;
            }
        }
        return false;
    }

    /// {@return whether a frame carries `expected` as its data}
    private static boolean data(EncodedFrame frame, byte[] expected) {
        return frame.data().equals(ByteBuffer.wrap(expected));
    }

    /// {@return whether a frame carries the data the writer of `kind` wrote}
    private static boolean original(MediaKind kind, EncodedFrame frame) {
        var data = frame.data();
        if (kind == MediaKind.VIDEO) {
            return writtenTimestamp(data).isPresent();
        }
        return data.remaining() == 60 && data.get(data.position()) == 0x78;
    }
}
