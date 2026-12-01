package com.github.auties00.parley.peer;

import com.github.auties00.parley.datachannel.DataChannel;
import com.github.auties00.parley.datachannel.DataChannelMessage;
import com.github.auties00.parley.event.EventStream;
import com.github.auties00.parley.ice.IceTransportState;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.stats.TransportStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers a BUNDLE group whose tagged section moves (the first transceiver is stopped): RFC 8843 keeps the group on
/// the transport it runs on, so its ICE agent, DTLS association and stats id survive, as browsers expect.
@DisplayName("BUNDLE tag moves")
class BundleTagMoveTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    @Test
    @DisplayName("keeps the transport id and starts no new gathering when the tagged section is stopped")
    void keepsTransport() {
        var a = peer();
        var b = peer();
        var audio = a.pc().addTransceiver(MediaKind.AUDIO);
        a.pc().addTransceiver(MediaKind.VIDEO);
        a.pc().createDataChannel("x");
        negotiate(a, b);
        var before = a.backend().last().transports();
        assertEquals(1, before.size());
        assertEquals("0", before.getFirst().id());
        var gatheringA = a.backend().gathering.size();
        var gatheringB = b.backend().gathering.size();
        audio.stop();
        negotiate(a, b);
        for (var side : List.of(a, b)) {
            var transports = side.backend().last().transports();
            assertEquals(1, transports.size(), "transports: " + transports);
            assertEquals("0", transports.getFirst().id(), "the group stays on its transport");
            assertEquals(List.of("1", "2"), transports.getFirst().mids());
            assertFalse(transports.getFirst().dtlsRestart());
            assertEquals(before.getFirst().local().usernameFragment().length(),
                    transports.getFirst().local().usernameFragment().length());
        }
        assertEquals(gatheringA, a.backend().gathering.size(), "no new transport gathers on the offerer");
        assertEquals(gatheringB, b.backend().gathering.size(), "no new transport gathers on the answerer");
    }

    @Test
    @DisplayName("signals the candidates of the kept transport on the newly tagged section")
    void candidatesOnNewTag() {
        var a = peer();
        var b = peer();
        var audio = a.pc().addTransceiver(MediaKind.AUDIO);
        a.pc().addTransceiver(MediaKind.VIDEO);
        negotiate(a, b);
        audio.stop();
        negotiate(a, b);
        a.pc().restartIce();
        a.pc().setLocalDescription(a.pc().createOffer());
        var transport = a.backend().gathering.getLast().getKey();
        assertEquals("0", transport);
        a.drain();
        a.backend().listener.onLocalCandidate(transport, "1 1 udp 2122260223 192.0.2.1 5000 typ host",
                Optional.empty(), Optional.empty());
        var candidate = a.drain().stream().filter(PeerConnectionEvent.IceCandidateGathered.class::isInstance)
                .map(PeerConnectionEvent.IceCandidateGathered.class::cast).findFirst().orElseThrow().candidate();
        assertEquals(Optional.of("1"), candidate.sdpMid());
        assertEquals(OptionalInt.of(1), candidate.sdpMLineIndex());
        var sections = Peers.parse(a.pc().localDescription().orElseThrow()).media();
        assertTrue(sections.get(1).attributes("candidate").contains("1 1 udp 2122260223 192.0.2.1 5000 typ host"),
                "the candidate is written on the tagged section");
        assertFalse(sections.get(0).attributes("candidate").contains("1 1 udp 2122260223 192.0.2.1 5000 typ host"));
    }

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
    @DisplayName("keeps a live connection's DTLS transport, state and data channel when the first transceiver stops")
    void liveConnection() throws Exception {
        try (var pc1 = loopback(); var pc2 = loopback(); var events = pc1.events(); var remoteEvents = pc2.events()) {
            var audio = pc1.addTransceiver(MediaKind.AUDIO);
            var video = pc1.addTransceiver(MediaKind.VIDEO);
            var channel = pc1.createDataChannel("x");
            exchange(pc1, pc2);
            assertTrue(channel.awaitOpen(TIMEOUT));
            awaitConnected(events, false);
            var remote = awaitConnected(remoteEvents, true).orElseThrow();
            var dtls = audio.sender().transport().orElseThrow();
            var statsIds = pc1.getStats().all(TransportStats.class).stream().map(TransportStats::id).toList();
            audio.stop();
            exchange(pc1, pc2);
            Thread.sleep(500);
            assertSame(dtls, video.sender().transport().orElseThrow(), "the BUNDLE transport is kept");
            assertEquals(statsIds, pc1.getStats().all(TransportStats.class).stream().map(TransportStats::id)
                    .toList());
            var steps = new ArrayList<String>();
            for (var stream : List.of(events, remoteEvents)) {
                for (var event = stream.next(Duration.ZERO); event.isPresent(); event = stream.next(Duration.ZERO)) {
                    // the nomination may still complete the first connection; only a step back is a reconnection
                    if (event.get() instanceof PeerConnectionEvent.ConnectionStateChanged(var state)
                            && state != PeerConnectionState.CONNECTED
                            || event.get() instanceof PeerConnectionEvent.IceConnectionStateChanged(var ice)
                            && ice != IceTransportState.CONNECTED && ice != IceTransportState.COMPLETED) {
                        steps.add((stream == events ? "offerer " : "answerer ") + event.get());
                    }
                }
            }
            assertEquals(List.of(), steps, "neither side reconnects");
            assertEquals(PeerConnectionState.CONNECTED, pc1.connectionState());
            channel.send("after");
            var message = remote.receive(TIMEOUT).orElseThrow();
            assertEquals("after", ((DataChannelMessage.Text) message).value());
        }
    }

    /// Reads `events` up to the connection state change to `CONNECTED` and, when `channel` is set, the data channel
    /// the peer opened, which the association may announce before or after it.
    ///
    /// @return the data channel the peer opened, when `channel` is set
    private static Optional<DataChannel> awaitConnected(EventStream<PeerConnectionEvent> events, boolean channel)
            throws InterruptedException {
        DataChannel opened = null;
        var connected = false;
        while (!connected || channel && opened == null) {
            switch (events.next(TIMEOUT).orElseThrow()) {
                case PeerConnectionEvent.RemoteDataChannel(var remote) -> opened = remote;
                case PeerConnectionEvent.ConnectionStateChanged(var state)
                        when state == PeerConnectionState.CONNECTED -> connected = true;
                default -> {
                }
            }
        }
        return Optional.ofNullable(opened);
    }
}
