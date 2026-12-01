package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Races between the application's calls and the transports of live loopback connections: statistics read while
/// the connection closes, renegotiates or restarts ICE, writes racing close, and calls made after close.
@DisplayName("API calls racing transport events")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class PeerRaceTest {
    /// How long a step may take.
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    /// {@return a connection gathering loopback UDP candidates only}
    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    /// Runs a non-trickle exchange from `offerer` to `answerer`.
    private static void negotiate(PeerConnection offerer, PeerConnection answerer) throws InterruptedException {
        offerer.setLocalDescription(offerer.createOffer());
        assertTrue(offerer.awaitIceGatheringComplete(TIMEOUT));
        answerer.setRemoteDescription(offerer.localDescription().orElseThrow());
        answerer.setLocalDescription(answerer.createAnswer());
        assertTrue(answerer.awaitIceGatheringComplete(TIMEOUT));
        offerer.setRemoteDescription(answerer.localDescription().orElseThrow());
    }

    /// {@return a thread reading statistics from `pc` until `stop` is set, recording what they throw}
    private static Thread statsReader(PeerConnection pc, AtomicBoolean stop, ConcurrentLinkedQueue<Throwable> failures,
                                      CountDownLatch started) {
        return Thread.ofVirtual().start(() -> {
            started.countDown();
            while (!stop.get()) {
                try {
                    pc.getStats();
                    for (var sender : pc.getSenders()) {
                        sender.getStats();
                    }
                    for (var receiver : pc.getReceivers()) {
                        receiver.getStats();
                    }
                } catch (Throwable throwable) {
                    failures.add(throwable);
                    return;
                }
            }
        });
    }

    @RepeatedTest(5)
    @DisplayName("getStats never throws while the connection closes under media")
    void statsDuringClose() throws Exception {
        var a = peer();
        var b = peer();
        var camera = LocalTrack.video("cam");
        a.addTrack(camera, "s");
        a.addTrack(LocalTrack.audio("mic"), "s");
        a.createDataChannel("d");
        negotiate(a, b);
        assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
        var stop = new AtomicBoolean();
        var failures = new ConcurrentLinkedQueue<Throwable>();
        var started = new CountDownLatch(4);
        var readers = List.of(statsReader(a, stop, failures, started), statsReader(b, stop, failures, started),
                statsReader(a, stop, failures, started), statsReader(b, stop, failures, started));
        var writer = Thread.ofVirtual().start(() -> {
            for (var index = 0; !stop.get(); index++) {
                try {
                    camera.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(new byte[]{0x10, 1, 2, 3}),
                            (index * 3000L) & 0xFFFF_FFFFL, index % 10 == 0));
                } catch (IllegalStateException ended) {
                    return;
                } catch (Throwable throwable) {
                    failures.add(throwable);
                    return;
                }
            }
        });
        started.await();
        Thread.sleep(50);
        a.close();
        Thread.sleep(20);
        b.close();
        stop.set(true);
        for (var reader : readers) {
            reader.join(TIMEOUT.toMillis());
        }
        writer.join(TIMEOUT.toMillis());
        assertTrue(failures.isEmpty(), "failures: " + failures);
        assertEquals(PeerConnectionState.CLOSED, a.connectionState());
        a.getStats();
    }

    @Test
    @DisplayName("getStats never throws across renegotiation, an ICE restart and a DTLS restart")
    void statsDuringRestarts() throws Exception {
        try (var a = peer(); var b = peer()) {
            a.addTrack(LocalTrack.audio("mic"), "s");
            negotiate(a, b);
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var stop = new AtomicBoolean();
            var failures = new ConcurrentLinkedQueue<Throwable>();
            var started = new CountDownLatch(2);
            var readers = List.of(statsReader(a, stop, failures, started), statsReader(b, stop, failures, started));
            started.await();
            a.addTrack(LocalTrack.video("cam"), "s");
            negotiate(a, b);
            a.restartIce();
            negotiate(a, b);
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            b.setLocalDescription(b.createOffer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            var offer = b.localDescription().orElseThrow();
            a.setRemoteDescription(JsepDescription.offer(offer.sdp().replaceAll("a=tls-id:[^\r]+",
                    "a=tls-id:restarted")));
            a.setLocalDescription(a.createAnswer());
            assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
            b.setRemoteDescription(a.localDescription().orElseThrow());
            stop.set(true);
            for (var reader : readers) {
                reader.join(TIMEOUT.toMillis());
            }
            assertTrue(failures.isEmpty(), "failures: " + failures);
        }
    }

    @Test
    @DisplayName("the W3C calls that check for closure fail with InvalidStateException, restartIce does nothing, and "
            + "close is idempotent")
    void afterClose() {
        var pc = peer();
        var transceiver = pc.addTransceiver(MediaKind.VIDEO);
        var offer = pc.createOffer();
        pc.close();
        pc.close();
        assertEquals(SignalingState.CLOSED, pc.signalingState());
        assertThrows(InvalidStateException.class, pc::createOffer);
        assertThrows(InvalidStateException.class, pc::createAnswer);
        assertThrows(InvalidStateException.class, () -> pc.setLocalDescription(offer));
        assertThrows(InvalidStateException.class, () -> pc.setRemoteDescription(offer));
        assertThrows(InvalidStateException.class, () -> pc.addTransceiver(MediaKind.AUDIO));
        assertThrows(InvalidStateException.class, () -> pc.addTrack(LocalTrack.audio("x"), "s"));
        assertThrows(InvalidStateException.class, () -> pc.createDataChannel("x"));
        pc.restartIce();
        assertThrows(InvalidStateException.class, () -> transceiver.sender().replaceTrack(LocalTrack.video("v")));
        pc.getStats();
    }

    @Test
    @DisplayName("a transceiver added while an answer is being applied raises negotiationneeded once, not twice")
    void negotiationNeededDuringApply() throws InterruptedException {
        var offerer = Peers.peer();
        var answerer = Peers.peer();
        offerer.pc().addTransceiver(MediaKind.AUDIO);
        var offer = offerer.pc().createOffer();
        offerer.pc().setLocalDescription(offer);
        answerer.pc().setRemoteDescription(offer);
        var answer = answerer.pc().createAnswer();
        try (var events = answerer.pc().events()) {
            while (events.next(Duration.ZERO).isPresent()) {
                // drains the events raised so far
            }
            answerer.backend().onApply = () -> {
                answerer.backend().onApply = () -> {
                };
                var adder = Thread.ofVirtual().start(() -> answerer.pc().addTransceiver(MediaKind.VIDEO));
                try {
                    adder.join();
                } catch (InterruptedException exception) {
                    throw new AssertionError(exception);
                }
            };
            answerer.pc().setLocalDescription(answer);
            var raised = 0;
            for (var event = events.next(Duration.ZERO); event.isPresent(); event = events.next(Duration.ZERO)) {
                if (event.get() instanceof PeerConnectionEvent.NegotiationNeeded) {
                    raised++;
                }
            }
            assertEquals(1, raised, "one negotiationneeded for the transceiver added during the operation");
        }
    }
}
