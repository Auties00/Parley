package com.github.auties00.parley.it;

import com.github.auties00.parley.datachannel.DataChannelMessage;
import com.github.auties00.parley.peer.IceCandidateInit;
import com.github.auties00.parley.peer.JsepDescription;
import com.github.auties00.parley.peer.JsepType;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.PeerConnectionState;
import com.github.auties00.parley.stats.TransportStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static com.github.auties00.parley.it.Loopback.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Connects two Parley peers the way most applications signal: each description is sent as soon as it is applied,
/// without its candidates, and every candidate, end of candidates included, follows on the same ordered channel as
/// the `IceCandidateGathered` events raise it, both ways, across an ICE restart.
@DisplayName("trickle ICE between two Parley peers")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class TrickleIceLoopbackTest {
    /// One direction of the signaling channel: the descriptions and candidates of one peer, delivered in order to the
    /// other by a thread of its own. A candidate gathered before its generation's description was sent waits for it.
    private static final class Side implements AutoCloseable {
        final Loopback.Peer peer;
        final List<Throwable> failures = new CopyOnWriteArrayList<>();
        final List<String> sentDescriptions = new CopyOnWriteArrayList<>();
        final AtomicInteger candidatesAdded = new AtomicInteger();
        final AtomicInteger endsAdded = new AtomicInteger();
        private final LinkedBlockingQueue<Object> inbox = new LinkedBlockingQueue<>();
        private final Object lock = new Object();
        private final List<IceCandidateInit> held = new ArrayList<>();
        private final Thread delivery;
        private Side other;
        private String sentUfrag;

        Side(Loopback.Peer peer) {
            this.peer = peer;
            peer.pc.addListener(event -> {
                if (event instanceof PeerConnectionEvent.IceCandidateGathered(var candidate, var _, var _)) {
                    trickle(candidate);
                }
            });
            this.delivery = Thread.ofVirtual().start(this::deliver);
        }

        /// Sends a candidate to the other side once the description of its generation was sent.
        private void trickle(IceCandidateInit candidate) {
            synchronized (lock) {
                if (sentUfrag != null && candidate.usernameFragment().map(sentUfrag::equals).orElse(true)) {
                    other.inbox.add(candidate);
                } else {
                    held.add(candidate);
                }
            }
        }

        /// Sends a description this side applied, as created, then the candidates of its generation gathered before.
        void sendDescription(JsepDescription description) {
            synchronized (lock) {
                sentDescriptions.add(description.sdp());
                other.inbox.add(description);
                sentUfrag = description.sdp().lines().filter(line -> line.startsWith("a=ice-ufrag:")).findFirst()
                        .orElseThrow().substring("a=ice-ufrag:".length()).strip();
                var waiting = List.copyOf(held);
                held.clear();
                waiting.forEach(this::trickle);
            }
        }

        /// Offers a new local description to the other side.
        void offer() {
            var offer = peer.pc.createOffer();
            peer.pc.setLocalDescription(offer);
            sendDescription(offer);
        }

        private void deliver() {
            try {
                while (true) {
                    var message = inbox.take();
                    try {
                        switch (message) {
                            case JsepDescription description -> {
                                peer.pc.setRemoteDescription(description);
                                if (description.type() == JsepType.OFFER) {
                                    var answer = peer.pc.createAnswer();
                                    peer.pc.setLocalDescription(answer);
                                    sendDescription(answer);
                                }
                            }
                            case IceCandidateInit candidate -> {
                                peer.pc.addIceCandidate(candidate);
                                if (candidate.isEndOfCandidates()) {
                                    endsAdded.incrementAndGet();
                                    // the global form, for every section, after the per-section one
                                    peer.pc.addIceCandidate(IceCandidateInit.endOfCandidates());
                                } else {
                                    candidatesAdded.incrementAndGet();
                                }
                            }
                            default -> throw new IllegalStateException("unexpected " + message);
                        }
                    } catch (RuntimeException exception) {
                        failures.add(exception);
                    }
                }
            } catch (InterruptedException exception) {
                // closed
            }
        }

        @Override
        public void close() {
            delivery.interrupt();
        }
    }

    /// {@return the local username fragment of the transport of `side`}
    private static String localUfrag(Side side) {
        return side.peer.pc.getStats().all(TransportStats.class).getFirst().iceLocalUsernameFragment().orElseThrow();
    }

    @Test
    @DisplayName("connects with descriptions sent before gathering and every candidate trickled, then restarts ICE")
    void trickleBothWaysWithRestart() throws Exception {
        try (var a = peer(); var b = peer(); var offerer = new Side(a); var answerer = new Side(b)) {
            offerer.other = answerer;
            answerer.other = offerer;
            a.pc.addTrack(LocalTrack.audio("mic"), List.of());
            b.pc.addTrack(LocalTrack.audio("theirs"), List.of());
            var channel = a.pc.createDataChannel("chat");
            offerer.offer();
            a.awaitState(PeerConnectionState.CONNECTED);
            b.awaitState(PeerConnectionState.CONNECTED);
            assertTrue(channel.awaitOpen(Loopback.TIMEOUT));
            var remote = b.await(PeerConnectionEvent.RemoteDataChannel.class, event -> true).channel();
            assertTrue(remote.awaitOpen(Loopback.TIMEOUT));
            assertFalse(offerer.sentDescriptions.getFirst().contains("a=candidate:"),
                    "the offer went out before gathering");
            assertFalse(answerer.sentDescriptions.getFirst().contains("a=candidate:"),
                    "the answer went out before gathering");
            var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
            while ((offerer.endsAdded.get() == 0 || answerer.endsAdded.get() == 0) && System.nanoTime() < deadline) {
                Thread.sleep(20);
            }
            assertTrue(answerer.candidatesAdded.get() > 0 && offerer.candidatesAdded.get() > 0,
                    "candidates trickled both ways");
            assertTrue(answerer.endsAdded.get() > 0 && offerer.endsAdded.get() > 0, "end of candidates both ways");

            var before = localUfrag(offerer);
            var ends = answerer.endsAdded.get();
            a.pc.restartIce();
            offerer.offer();
            deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
            while ((localUfrag(offerer).equals(before) || answerer.endsAdded.get() == ends
                    || a.pc.connectionState() != PeerConnectionState.CONNECTED) && System.nanoTime() < deadline) {
                Thread.sleep(20);
            }
            assertNotEquals(before, localUfrag(offerer), "the restart changed the credentials");
            assertTrue(answerer.endsAdded.get() > ends, "the new generation's candidates ended too");
            assertEquals(PeerConnectionState.CONNECTED, a.pc.connectionState());
            remote.send("after the restart");
            var message = channel.receive(Loopback.TIMEOUT).orElseThrow();
            assertEquals("after the restart", assertInstanceOf(DataChannelMessage.Text.class, message).value());
            assertEquals(List.of(), offerer.failures, "the offerer applied every signal");
            assertEquals(List.of(), answerer.failures, "the answerer applied every signal");
            assertEquals(Optional.of(true), a.pc.canTrickleIceCandidates());
        }
    }
}
