package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Runs a real RFC 3550 SSRC collision through the transport: the peer sends on the SSRC this side sends on, the RTP
/// session moves the sender to a new SSRC, the connection asks for a negotiation, and after it the media keeps
/// flowing under the new SSRC.
@DisplayName("SSRC collision over loopback")
class SsrcCollisionLoopbackTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    /// {@return a connection gathering loopback UDP candidates only}
    private static PeerConnection loopback() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    /// Runs one complete exchange with every candidate in the descriptions.
    private static void exchange(PeerConnection offerer, PeerConnection answerer) throws InterruptedException {
        offerer.setLocalDescription(offerer.createOffer());
        assertTrue(offerer.awaitIceGatheringComplete(TIMEOUT));
        answerer.setRemoteDescription(offerer.localDescription().orElseThrow());
        answerer.setLocalDescription(answerer.createAnswer());
        assertTrue(answerer.awaitIceGatheringComplete(TIMEOUT));
        offerer.setRemoteDescription(answerer.localDescription().orElseThrow());
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("moves the sender to a new SSRC, re-signals it and keeps sending after the next negotiation")
    void collision() throws Exception {
        try (var a = loopback(); var b = loopback(); var events = a.events()) {
            var mine = LocalTrack.audio("mine");
            var theirs = LocalTrack.audio("theirs");
            var sender = a.addTrack(mine);
            var peerSender = b.addTrack(theirs);
            var ssrc = sender.layers().getFirst().ssrc();
            synchronized (b.lock()) {
                peerSender.replaceSsrc(peerSender.layers().getFirst().ssrc(), ssrc);
            }
            exchange(a, b);
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            // the negotiationneeded of addTrack and the other events of the first exchange
            while (events.next(Duration.ZERO).isPresent()) {
                Thread.onSpinWait();
            }
            var running = new AtomicBoolean(true);
            var writer = Thread.ofVirtual().start(() -> {
                var index = 0L;
                while (running.get()) {
                    mine.write(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.allocate(60), index * 960, false));
                    theirs.write(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.allocate(60), index * 960, false));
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
                var needed = false;
                while (!needed && System.nanoTime() < deadline) {
                    var event = events.next(Duration.ofMillis(200));
                    needed = event.isPresent() && event.get() instanceof PeerConnectionEvent.NegotiationNeeded;
                }
                assertTrue(needed, "no negotiationneeded after the collision");
                var moved = sender.layers().getFirst().ssrc();
                assertNotEquals(ssrc, moved, "the sender moved to a new SSRC");
                var offer = a.createOffer();
                assertTrue(offer.sdp().contains("a=ssrc:" + moved + " "), "the offer announces the new SSRC");
                var backend = (TransportBackend) a.backend();
                var stream = backend.sendStream(sender, "").orElseThrow();
                assertEquals(moved, stream.config().ssrc());
                exchange(a, b);
                assertSame(stream, backend.sendStream(sender, "").orElseThrow(),
                        "a negotiation that only announced the new SSRC keeps the stream");
                var before = sent(a, moved);
                Thread.sleep(1_000);
                var after = sent(a, moved);
                assertTrue(after > before, "the stream keeps sending under the new SSRC: " + before + " -> " + after);
                assertEquals(moved, sender.layers().getFirst().ssrc());
            } finally {
                running.set(false);
                writer.join();
            }
        }
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("reports the peer's new SSRC as a new inbound-rtp object whose counters start afresh")
    void inboundAcrossCollision() throws Exception {
        try (var a = loopback(); var b = loopback()) {
            var mine = LocalTrack.audio("mine");
            var theirs = LocalTrack.audio("theirs");
            var sender = a.addTrack(mine);
            var peerSender = b.addTrack(theirs);
            var ssrc = sender.layers().getFirst().ssrc();
            exchange(a, b);
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var running = new AtomicBoolean(true);
            var writer = Thread.ofVirtual().start(() -> {
                var index = 0L;
                while (running.get()) {
                    mine.write(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.allocate(60), index * 960, false));
                    theirs.write(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.allocate(60), index * 960, false));
                    index++;
                    try {
                        Thread.sleep(20);
                    } catch (InterruptedException exception) {
                        return;
                    }
                }
            });
            try {
                var before = await(b, stats -> stats.ssrc() == ssrc && stats.packetsReceived() >= 50);
                assertTrue(before.id().contains(Long.toString(ssrc)), "the id names the SSRC: " + before.id());
                // the peer takes this side's SSRC, so this side's sender moves to a new one
                synchronized (b.lock()) {
                    peerSender.replaceSsrc(peerSender.layers().getFirst().ssrc(), ssrc);
                }
                exchange(b, a);
                var deadline = System.nanoTime() + TIMEOUT.toNanos();
                while (sender.layers().getFirst().ssrc() == ssrc && System.nanoTime() < deadline) {
                    Thread.sleep(20);
                }
                var moved = sender.layers().getFirst().ssrc();
                assertNotEquals(ssrc, moved, "the sender moved to a new SSRC");
                var switched = await(b, stats -> stats.ssrc() == moved && stats.packetsReceived() >= 10);
                assertNotEquals(before.id(), switched.id(), "a new SSRC is a new object");
                var report = b.getStats();
                assertTrue(report.get(before.id()).isEmpty(), "the old SSRC's object is gone");
                var sentOnMoved = sent(a, moved);
                assertTrue(switched.packetsReceived() <= sentOnMoved, "the new object counts only the new SSRC: "
                        + switched.packetsReceived() + " received, " + sentOnMoved + " sent on it");
                // a negotiation that announces the new SSRC keeps the object and its counters
                exchange(a, b);
                var resignaled = await(b, stats -> stats.ssrc() == moved);
                assertEquals(switched.id(), resignaled.id());
                assertTrue(resignaled.packetsReceived() >= switched.packetsReceived(), "packetsReceived went from "
                        + switched.packetsReceived() + " to " + resignaled.packetsReceived());
            } finally {
                running.set(false);
                writer.join();
            }
        }
    }

    /// {@return the first inbound audio statistics of `pc` that `condition` accepts, waiting up to the timeout}
    private static com.github.auties00.parley.stats.InboundRtpStreamStats await(PeerConnection pc,
            java.util.function.Predicate<com.github.auties00.parley.stats.InboundRtpStreamStats> condition)
            throws InterruptedException {
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (true) {
            var match = pc.getStats().all(com.github.auties00.parley.stats.InboundRtpStreamStats.class).stream()
                    .filter(condition).findFirst();
            if (match.isPresent()) {
                return match.get();
            }
            if (System.nanoTime() > deadline) {
                throw new AssertionError("no inbound statistics matched: "
                        + pc.getStats().all(com.github.auties00.parley.stats.InboundRtpStreamStats.class));
            }
            Thread.sleep(20);
        }
    }

    /// {@return the packets the outbound stream of `ssrc` sent}
    private static long sent(PeerConnection pc, long ssrc) {
        return pc.getStats().all(OutboundRtpStreamStats.class).stream().filter(stats -> stats.ssrc() == ssrc)
                .mapToLong(OutboundRtpStreamStats::packetsSent).findFirst().orElse(-1);
    }
}
