package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.sframe.SFrameBaseKey;
import com.github.auties00.parley.sframe.SFrameCipherSuite;
import com.github.auties00.parley.sframe.SFrameContext;
import com.github.auties00.parley.sframe.SFrameTransform;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// SFrame between two peer connections: an [SFrameTransform] set on an audio [RtpSender] seals every frame end to end,
/// and the one set on the [RtpReceiver] opens it before the receiver's encoded transform and track see it; a receiver
/// without the key drops every frame.
@DisplayName("SFrame on senders and receivers")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class SFrameDelegationTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    /// An Opus packet of one 20 ms frame.
    private static final byte[] OPUS = {(byte) 0xF8, 7, 7, 7, 1, 2, 3};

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

    @Test
    @DisplayName("seals audio on the sender and opens it before the receiver's track")
    void audio() throws Exception {
        var key = SFrameBaseKey.of("shared end to end".getBytes(StandardCharsets.US_ASCII));
        var suite = SFrameCipherSuite.Standard.AES_128_CTR_HMAC_SHA256_80;
        var senderContext = SFrameContext.of(suite);
        senderContext.addEncryptionKey(11, key);
        var receiverContext = SFrameContext.of(suite);
        receiverContext.addDecryptionKey(11, key);
        try (var a = peer(); var b = peer()) {
            var track = LocalTrack.audio("mic");
            var sender = a.addTrack(track, "s");
            var encryptor = SFrameTransform.encrypting(senderContext, 11);
            sender.setFrameTransform(encryptor);
            assertSame(encryptor, sender.frameTransform());
            negotiate(a, b);
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var receiver = b.getReceivers().stream().filter(candidate -> candidate.track().kind() == MediaKind.AUDIO)
                    .findFirst().orElseThrow();
            receiver.setFrameTransform(SFrameTransform.decrypting(receiverContext));
            var seen = new ConcurrentLinkedQueue<byte[]>();
            receiver.setTransform((frame, output) -> {
                var bytes = new byte[frame.size()];
                frame.data().get(bytes);
                seen.add(bytes);
                output.accept(frame);
            });
            var stop = new AtomicBoolean();
            var writer = Thread.ofVirtual().start(() -> {
                for (var index = 0; !stop.get(); index++) {
                    try {
                        track.write(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(OPUS),
                                (index * 960L) & 0xFFFF_FFFFL, true));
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
                assertTrue(seen.size() >= 20, "frames delivered: " + seen.size() + ", " + receiverContext.statistics());
                for (var bytes : seen) {
                    assertEquals(Arrays.toString(OPUS), Arrays.toString(bytes));
                }
                assertTrue(receiverContext.statistics().decrypted() >= seen.size());
                assertTrue(senderContext.statistics().encrypted() >= seen.size());
                assertEquals(0, receiverContext.statistics().authenticationFailures());
            } finally {
                stop.set(true);
                writer.join();
                track.close();
            }
        }
    }

    @Test
    @DisplayName("drops every frame at a receiver that lacks the key")
    void withoutKey() throws Exception {
        var suite = SFrameCipherSuite.Standard.AES_128_GCM_SHA256_128;
        var senderContext = SFrameContext.of(suite);
        senderContext.addEncryptionKey(1, SFrameBaseKey.of(new byte[16]));
        var receiverContext = SFrameContext.of(suite);
        try (var a = peer(); var b = peer()) {
            var track = LocalTrack.audio("mic");
            a.addTrack(track, "s").setFrameTransform(SFrameTransform.encrypting(senderContext, 1));
            negotiate(a, b);
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            assertTrue(b.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var receiver = b.getReceivers().stream().filter(candidate -> candidate.track().kind() == MediaKind.AUDIO)
                    .findFirst().orElseThrow();
            receiver.setFrameTransform(SFrameTransform.decrypting(receiverContext));
            var seen = new ConcurrentLinkedQueue<byte[]>();
            receiver.setTransform((frame, output) -> seen.add(new byte[0]));
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            for (var index = 0; System.nanoTime() < deadline && receiverContext.statistics().unknownKey() < 10;
                 index++) {
                track.write(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(OPUS), (index * 960L) & 0xFFFF_FFFFL,
                        true));
                Thread.sleep(20);
            }
            assertTrue(receiverContext.statistics().unknownKey() >= 10, "sent " + senderContext.statistics()
                    + ", received " + receiverContext.statistics());
            assertEquals(0, seen.size(), "nothing reaches the track");
            track.close();
        }
    }
}
