package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.net.MonotonicClock;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.OptionalLong;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the encoder targets of a sender that stopped sending its track, over live loopback connections: neither a
/// bitrate allocation that was in flight on the congestion thread when the sender closed, stopped or took another
/// track, nor the allocations that follow `RtpTransceiver.stop()` before the renegotiation, give the track a target
/// of that sender again.
///
/// The in-flight allocation is held with the connection's clock, which parks the first read made from
/// `TransportBackend.allocateLocked` once armed: that read comes after the allocation took the sender's track.
@DisplayName("encoder targets of a sender that stopped sending")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class StoppedSenderTargetTest {
    /// How long a step may take.
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    /// {@return a connection gathering loopback UDP candidates only, on `clock`}
    private static PeerConnection peer(MonotonicClock clock) {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .clock(clock)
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

    /// {@return a thread that writes a video frame to each of `tracks` every 15 ms until `stop` is set}
    private static Thread writer(AtomicBoolean stop, List<LocalVideoTrack> tracks) {
        return Thread.ofVirtual().start(() -> {
            var payload = new byte[1200];
            for (var index = 0; !stop.get(); index++) {
                var keyFrame = index % 60 == 0;
                payload[0] = (byte) (keyFrame ? 0x10 : 0x11);
                for (var track : tracks) {
                    try {
                        track.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(payload.clone()), index * 3000L,
                                keyFrame));
                    } catch (IllegalStateException ended) {
                        // the track ended with the test
                    }
                }
                try {
                    Thread.sleep(15);
                } catch (InterruptedException exception) {
                    return;
                }
            }
        });
    }

    /// Waits until `condition` holds, failing with `message` after [#TIMEOUT].
    private static void await(BooleanSupplier condition, String message) throws InterruptedException {
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (!condition.getAsBoolean()) {
            assertTrue(System.nanoTime() < deadline, message);
            Thread.sleep(5);
        }
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"close", "replaceTrack", "stop"})
    @DisplayName("an allocation in flight does not bring back the target a sender forgot")
    void lateAllocation(String mode) throws Exception {
        var armed = new AtomicBoolean();
        var parked = new CountDownLatch(1);
        var proceed = new CountDownLatch(1);
        MonotonicClock clock = () -> {
            if (armed.get() && StackWalker.getInstance().walk(frames -> frames.limit(4)
                    .anyMatch(frame -> frame.getMethodName().equals("allocateLocked")))
                    && armed.compareAndSet(true, false)) {
                parked.countDown();
                try {
                    proceed.await(TIMEOUT.toSeconds(), TimeUnit.SECONDS);
                } catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                }
            }
            return System.nanoTime();
        };
        var track = LocalTrack.video("cam");
        var stop = new AtomicBoolean();
        var writer = writer(stop, List.of(track));
        var a = peer(clock);
        var b = peer(MonotonicClock.system());
        try {
            var sender = a.addTrack(track, "s");
            negotiate(a, b);
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            await(() -> track.senderTarget(sender, "").isPresent(), "the track never got a target");
            armed.set(true);
            assertTrue(parked.await(TIMEOUT.toSeconds(), TimeUnit.SECONDS), "no allocation ran");
            var action = Thread.ofVirtual().start(() -> {
                switch (mode) {
                    case "close" -> a.close();
                    case "replaceTrack" -> sender.replaceTrack(LocalTrack.video("other"));
                    default -> a.getTransceivers().getFirst().stop();
                }
            });
            await(() -> track.senderTarget(sender, "").isEmpty(), "the sender kept its target");
            proceed.countDown();
            assertTrue(action.join(TIMEOUT));
            // The parked allocation ends within microseconds of its release; later ones are covered as well
            Thread.sleep(500);
            assertEquals(OptionalLong.empty(), track.senderTarget(sender, ""),
                    "the allocation in flight registered the sender's target again");
            assertEquals(OptionalLong.empty(), track.targetBitrate());
        } finally {
            proceed.countDown();
            stop.set(true);
            a.close();
            b.close();
            writer.join(2000);
        }
    }

    @Test
    @DisplayName("a stopped transceiver takes no share of the estimate before the renegotiation")
    void stoppedTransceiver() throws Exception {
        var camera = LocalTrack.video("cam");
        var screen = LocalTrack.video("screen");
        var stop = new AtomicBoolean();
        var writer = writer(stop, List.of(camera, screen));
        var a = peer(MonotonicClock.system());
        var b = peer(MonotonicClock.system());
        try {
            var sender = a.addTrack(camera, "s");
            a.addTrack(screen, "s");
            negotiate(a, b);
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            await(() -> camera.targetBitrate().isPresent() && screen.targetBitrate().isPresent(),
                    "the tracks never got a target");
            a.getTransceivers().getFirst().stop();
            // Longer than the refresh interval of the encoder targets, with feedback for the screen track arriving
            var deadline = System.nanoTime() + 3 * TransportBackend.ENCODER_TARGET_REFRESH_NANOS;
            while (System.nanoTime() < deadline) {
                assertEquals(OptionalLong.empty(), camera.senderTarget(sender, ""),
                        "the stopped sender was allocated a target again");
                assertEquals(OptionalLong.empty(), camera.targetBitrate());
                assertTrue(screen.targetBitrate().isPresent());
                Thread.sleep(20);
            }
        } finally {
            stop.set(true);
            a.close();
            b.close();
            writer.join(2000);
        }
    }
}
