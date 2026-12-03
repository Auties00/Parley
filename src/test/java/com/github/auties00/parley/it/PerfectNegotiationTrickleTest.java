package com.github.auties00.parley.it;

import com.github.auties00.parley.peer.IceCandidateInit;
import com.github.auties00.parley.peer.JsepDescription;
import com.github.auties00.parley.peer.JsepType;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.PeerConnection;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.PeerConnectionState;
import com.github.auties00.parley.peer.SignalingState;
import com.github.auties00.parley.stats.TransportStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;

import static com.github.auties00.parley.it.Loopback.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Runs the W3C perfect negotiation pattern between two Parley peers with the candidates forwarded from a listener,
/// as the documentation of `IceCandidateGathered` asks: descriptions and candidates share one ordered channel, and a
/// candidate waits until the description that carries its username fragment was sent. Simultaneous offers and an
/// ICE restart then never make `addIceCandidate` fail.
@DisplayName("perfect negotiation with candidates forwarded from a listener")
@Timeout(value = 240, unit = TimeUnit.SECONDS)
class PerfectNegotiationTrickleTest {
    private static final Object NEGOTIATE = new Object();

    /// One peer of the pattern: a worker applies what the other side sent and negotiates when asked to, and the
    /// connection's listener forwards the candidates.
    private static final class Agent implements AutoCloseable {
        final PeerConnection pc;
        final boolean polite;
        final List<Throwable> failures = new CopyOnWriteArrayList<>();
        final AtomicInteger ignoredOffers = new AtomicInteger();
        final AtomicInteger candidatesAdded = new AtomicInteger();
        private final LinkedBlockingQueue<Object> inbox = new LinkedBlockingQueue<>();
        private final Object sendLock = new Object();
        private final List<IceCandidateInit> held = new ArrayList<>();
        private final List<String> sentUfrags = new ArrayList<>();
        private final Thread worker;
        private Agent other;
        private boolean ignoreOffer;

        Agent(PeerConnection pc, boolean polite) {
            this.pc = pc;
            this.polite = polite;
            pc.addListener(event -> {
                switch (event) {
                    case PeerConnectionEvent.NegotiationNeeded _ -> inbox.add(NEGOTIATE);
                    case PeerConnectionEvent.IceCandidateGathered(var candidate, var _, var _) -> forward(candidate);
                    default -> {
                    }
                }
            });
            this.worker = Thread.ofVirtual().start(this::run);
        }

        /// Sends a candidate, from the listener's thread, unless the description of its generation is still unsent.
        private void forward(IceCandidateInit candidate) {
            synchronized (sendLock) {
                if (candidate.usernameFragment().map(sentUfrags::contains).orElse(!sentUfrags.isEmpty())) {
                    other.inbox.add(candidate);
                } else {
                    held.add(candidate);
                }
            }
        }

        /// Sends a description this side applied, then the candidates that waited for it.
        private void send(JsepDescription description) {
            synchronized (sendLock) {
                other.inbox.add(description);
                description.sdp().lines().filter(line -> line.startsWith("a=ice-ufrag:"))
                        .map(line -> line.substring("a=ice-ufrag:".length()).strip()).forEach(sentUfrags::add);
                var waiting = List.copyOf(held);
                held.clear();
                waiting.forEach(this::forward);
            }
        }

        private void run() {
            try {
                while (true) {
                    var message = inbox.take();
                    try {
                        handle(message);
                    } catch (RuntimeException exception) {
                        failures.add(new IllegalStateException("handling " + message + " in "
                                + pc.signalingState(), exception));
                    }
                }
            } catch (InterruptedException exception) {
                // closed
            }
        }

        private void handle(Object message) {
            switch (message) {
                case JsepDescription description -> {
                    var collision = description.type() == JsepType.OFFER
                            && pc.signalingState() != SignalingState.STABLE;
                    ignoreOffer = !polite && collision;
                    if (ignoreOffer) {
                        ignoredOffers.incrementAndGet();
                        return;
                    }
                    pc.setRemoteDescription(description);
                    if (description.type() == JsepType.OFFER) {
                        send(pc.setLocalDescription());
                    }
                }
                case IceCandidateInit candidate -> {
                    try {
                        pc.addIceCandidate(candidate);
                        candidatesAdded.incrementAndGet();
                    } catch (RuntimeException exception) {
                        // the pattern drops the candidates of an offer it ignored
                        if (!ignoreOffer) {
                            throw exception;
                        }
                    }
                }
                default -> {
                    // negotiationneeded fires again once the state is stable
                    if (pc.signalingState() == SignalingState.STABLE) {
                        send(pc.setLocalDescription());
                    }
                }
            }
        }

        @Override
        public void close() {
            worker.interrupt();
        }
    }

    /// Waits until `condition` holds or a side failed.
    private static void await(String what, Agent a, Agent b, BooleanSupplier condition) throws InterruptedException {
        var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
        while (!condition.getAsBoolean()) {
            assertEquals(List.of(), a.failures, "the polite side failed");
            assertEquals(List.of(), b.failures, "the impolite side failed");
            assertTrue(System.nanoTime() < deadline, what + " did not happen: " + a.pc + " " + b.pc);
            Thread.sleep(5);
        }
    }

    /// {@return the local username fragment of the transport of `pc`}
    private static String localUfrag(PeerConnection pc) {
        return pc.getStats().all(TransportStats.class).getFirst().iceLocalUsernameFragment().orElseThrow();
    }

    @Test
    @DisplayName("survives simultaneous offers and an ICE restart without a failed addIceCandidate")
    void glareAndRestart() throws Exception {
        try (var a = peer(); var b = peer(); var polite = new Agent(a.pc, true);
             var impolite = new Agent(b.pc, false)) {
            polite.other = impolite;
            impolite.other = polite;
            a.pc.createDataChannel("control");
            a.awaitState(PeerConnectionState.CONNECTED);
            b.awaitState(PeerConnectionState.CONNECTED);
            for (var round = 0; round < 8; round++) {
                var id = round;
                var first = Thread.ofVirtual().start(() -> a.pc.addTransceiver(LocalTrack.audio("a" + id)));
                b.pc.addTransceiver(LocalTrack.audio("b" + id));
                first.join();
                var expected = (round + 1) * 2;
                await("round " + round, polite, impolite, () -> a.pc.signalingState() == SignalingState.STABLE
                        && b.pc.signalingState() == SignalingState.STABLE
                        && a.pc.getTransceivers().size() == expected && b.pc.getTransceivers().size() == expected
                        && a.pc.getTransceivers().stream().allMatch(t -> t.currentDirection().isPresent())
                        && b.pc.getTransceivers().stream().allMatch(t -> t.currentDirection().isPresent()));
            }
            var before = localUfrag(a.pc);
            var added = impolite.candidatesAdded.get();
            a.pc.restartIce();
            await("the ICE restart", polite, impolite, () -> !localUfrag(a.pc).equals(before)
                    && a.pc.signalingState() == SignalingState.STABLE
                    && b.pc.signalingState() == SignalingState.STABLE
                    && impolite.candidatesAdded.get() > added
                    && a.pc.connectionState() == PeerConnectionState.CONNECTED
                    && b.pc.connectionState() == PeerConnectionState.CONNECTED);
            assertNotEquals(before, localUfrag(a.pc));
            assertEquals(List.of(), polite.failures);
            assertEquals(List.of(), impolite.failures);
        }
    }
}
