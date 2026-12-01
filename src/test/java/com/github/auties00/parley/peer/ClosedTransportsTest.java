package com.github.auties00.parley.peer;

import com.github.auties00.parley.datachannel.SctpTransportState;
import com.github.auties00.parley.dtls.DtlsState;
import com.github.auties00.parley.event.EventStream;
import com.github.auties00.parley.ice.IceTransportState;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the transports of a closed connection: webrtc-pc's close moves the SCTP and DTLS transports to `closed`
/// and keeps them, so `sctp` and the senders' and receivers' `transport` still return them, each the same object.
@DisplayName("transports after close")
class ClosedTransportsTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    /// {@return a connection gathering loopback UDP candidates only}
    private static PeerConnection loopback() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    @Test
    @DisplayName("keeps the SCTP and DTLS transports, closed and with the same identity, after close")
    void keptClosed() throws Exception {
        try (var a = loopback(); var b = loopback()) {
            var transceiver = a.addTransceiver(MediaKind.AUDIO);
            var channel = a.createDataChannel("x");
            a.setLocalDescription(a.createOffer());
            assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
            b.setRemoteDescription(a.localDescription().orElseThrow());
            b.setLocalDescription(b.createAnswer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            a.setRemoteDescription(b.localDescription().orElseThrow());
            assertTrue(channel.awaitOpen(TIMEOUT));
            var sctp = a.sctp().orElseThrow();
            assertSame(sctp, a.sctp().orElseThrow(), "the attribute returns one object");
            var dtls = transceiver.sender().transport().orElseThrow();
            a.close();
            assertSame(sctp, a.sctp().orElseThrow());
            assertEquals(SctpTransportState.CLOSED, sctp.state());
            assertSame(dtls, transceiver.sender().transport().orElseThrow());
            assertSame(dtls, transceiver.receiver().transport().orElseThrow());
            assertEquals(DtlsState.CLOSED, dtls.state());
            assertSame(dtls, sctp.transport());
        }
    }

    @Test
    @DisplayName("raises the final CLOSED state on every event source before its stream ends")
    void closedLastEverywhere() throws Exception {
        try (var a = loopback(); var b = loopback()) {
            var transceiver = a.addTransceiver(MediaKind.AUDIO);
            var channel = a.createDataChannel("x");
            var connectionEvents = a.events();
            a.setLocalDescription(a.createOffer());
            assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
            b.setRemoteDescription(a.localDescription().orElseThrow());
            b.setLocalDescription(b.createAnswer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            a.setRemoteDescription(b.localDescription().orElseThrow());
            assertTrue(channel.awaitOpen(TIMEOUT));
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var sctpEvents = a.sctp().orElseThrow().events();
            var dtls = transceiver.sender().transport().orElseThrow();
            var dtlsEvents = dtls.events();
            var iceEvents = dtls.iceTransport().events();
            a.close();
            var connection = collect(connectionEvents);
            assertEquals(new PeerConnectionEvent.SignalingStateChanged(SignalingState.CLOSED), connection.getLast());
            assertEquals(1, connection.stream().filter(event -> event
                    .equals(new PeerConnectionEvent.ConnectionStateChanged(PeerConnectionState.CLOSED))).count(),
                    "the connection state change: " + connection);
            assertEquals(1, connection.stream().filter(event -> event
                    .equals(new PeerConnectionEvent.IceConnectionStateChanged(IceTransportState.CLOSED))).count(),
                    "the ICE connection state change: " + connection);
            var sctp = collect(sctpEvents);
            assertEquals(SctpTransportState.CLOSED, sctp.getLast(), sctp.toString());
            assertEquals(1, sctp.stream().filter(SctpTransportState.CLOSED::equals).count(), sctp.toString());
            var dtlsStates = collect(dtlsEvents);
            assertEquals(DtlsState.CLOSED, dtlsStates.getLast(), dtlsStates.toString());
            assertEquals(1, dtlsStates.stream().filter(DtlsState.CLOSED::equals).count(), dtlsStates.toString());
            var ice = collect(iceEvents);
            assertEquals(new PeerIceTransportEvent.StateChanged(IceTransportState.CLOSED), ice.getLast(),
                    ice.toString());
            assertEquals(1, ice.stream().filter(new PeerIceTransportEvent.StateChanged(IceTransportState.CLOSED)
                    ::equals).count(), ice.toString());
            assertFalse(connection.isEmpty());
        }
    }

    /// {@return every event `stream` delivers until it ends; fails when it does not end in time}
    private static <E> List<E> collect(EventStream<E> stream) throws InterruptedException {
        var result = new java.util.ArrayList<E>();
        while (true) {
            try {
                var event = stream.next(TIMEOUT);
                assertTrue(event.isPresent(), "the stream ended after " + result);
                result.add(event.get());
            } catch (java.util.NoSuchElementException ended) {
                return result;
            }
        }
    }
}
