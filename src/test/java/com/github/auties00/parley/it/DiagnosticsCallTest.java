package com.github.auties00.parley.it;

import com.github.auties00.parley.datachannel.DataChannelMessage;
import com.github.auties00.parley.diagnostics.JfrCapture;
import com.github.auties00.parley.diagnostics.LogContext;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import jdk.jfr.consumer.RecordedEvent;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;

import static com.github.auties00.parley.it.Loopback.connect;
import static com.github.auties00.parley.it.Loopback.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A loopback call with audio and a data channel under a JFR recording: the events an operator debugs a call with
/// are committed with the context of the connection and transport that raised them, and the threads the connection
/// starts carry that context.
@DisplayName("diagnostics of a call")
@Timeout(value = 90, unit = TimeUnit.SECONDS)
class DiagnosticsCallTest {
    @Test
    @DisplayName("records the connection, ICE, DTLS, SCTP and data channel events of a call, with its context")
    void call() throws Exception {
        try (var jfr = JfrCapture.all(); var a = peer(); var b = peer()) {
            var contexts = new CopyOnWriteArrayList<LogContext>();
            a.pc.addListener(_ -> contexts.add(LogContext.current()));
            var track = LocalTrack.audio("mic");
            a.pc.addTrack(track, List.of("stream"));
            var channel = a.pc.createDataChannel("chat");
            connect(a, b);
            var remote = b.await(PeerConnectionEvent.RemoteDataChannel.class, _ -> true).channel();
            channel.awaitOpen(Loopback.TIMEOUT);
            channel.send("hello");
            assertEquals(new DataChannelMessage.Text("hello"), remote.receive(Loopback.TIMEOUT).orElseThrow());
            for (var index = 0; index < 50; index++) {
                track.write(PeerConnectionLoopbackTest.opusFrame(index * 960L));
                Thread.sleep(20);
            }

            assertFalse(contexts.isEmpty());
            var connection = contexts.getFirst().connection().orElseThrow();
            assertTrue(connection.startsWith("pc-"), connection);
            assertTrue(contexts.stream().allMatch(context -> context.connection().orElseThrow().equals(connection)));
            jfr.await("parley.PeerConnectionState", event -> connection.equals(event.getString("connection"))
                    && "connection".equals(event.getString("machine"))
                    && "CONNECTED".equals(event.getString("state")));
            jfr.await("parley.PeerConnectionState", event -> "signaling".equals(event.getString("machine"))
                    && "STABLE".equals(event.getString("state")));
            jfr.await("parley.PeerConnectionState", event -> "iceGathering".equals(event.getString("machine"))
                    && "COMPLETE".equals(event.getString("state")));

            var handshake = jfr.await("parley.DtlsHandshake", event -> connection.equals(event.getString("connection"))
                    && "CONNECTED".equals(event.getString("outcome")));
            assertEquals("dtls", handshake.getString("component"));
            assertNotNull(handshake.getString("transport"));
            assertNotNull(handshake.getString("version"));
            assertFalse(handshake.getDuration().isNegative());
            assertTrue(handshake.getDuration().compareTo(Duration.ZERO) > 0);

            jfr.await("parley.IceTransportState", event -> connection.equals(event.getString("connection"))
                    && ("CONNECTED".equals(event.getString("state")) || "COMPLETED".equals(event.getString("state"))));
            var succeeded = jfr.await("parley.IceCandidatePairState",
                    event -> connection.equals(event.getString("connection"))
                            && "SUCCEEDED".equals(event.getString("state")));
            assertEquals("ice", succeeded.getString("component"));
            var selected = jfr.await("parley.IceSelectedPair",
                    event -> connection.equals(event.getString("connection")));
            assertTrue(selected.getLong("selectionChanges") >= 1);

            jfr.await("parley.SctpAssociation", event -> connection.equals(event.getString("connection"))
                    && "CONNECTED".equals(event.getString("state")));
            var opened = jfr.await("parley.DataChannel", event -> connection.equals(event.getString("connection"))
                    && "OPEN".equals(event.getString("event")));
            assertEquals("chat", opened.getString("label"));
            assertTrue(opened.getInt("streamId") >= 0);

            var other = jfr.await("parley.DtlsHandshake", event -> !connection.equals(event.getString("connection"))
                    && "CONNECTED".equals(event.getString("outcome")));
            assertNotEquals(connection, other.getString("connection"));

            assertTrue(jfr.dumped("parley.DtlsHandshake").stream()
                    .filter(event -> connection.equals(event.getString("connection")))
                    .allMatch(event -> event.getString("cipherSuite").startsWith("TLS_")
                            && event.getString("srtpProfile") != null));
            var pairs = jfr.dumped("parley.IceSelectedPair").stream()
                    .filter(event -> connection.equals(event.getString("connection")))
                    .map(event -> event.getString("localCandidate") + " -> " + event.getString("remoteCandidate"))
                    .toList();
            // a check that arrives before the peer's candidate is signalled pairs with a peer-reflexive one
            assertTrue(pairs.stream().allMatch(pair -> pair.startsWith("host udp ")
                    && (pair.contains(" -> host udp ") || pair.contains(" -> prflx udp "))), pairs::toString);

            a.close();
            jfr.await("parley.PeerConnectionState", event -> connection.equals(event.getString("connection"))
                    && "connection".equals(event.getString("machine"))
                    && "CLOSED".equals(event.getString("state")));
            jfr.await("parley.DataChannel", event -> connection.equals(event.getString("connection"))
                    && "CLOSED".equals(event.getString("event")));
            jfr.await("parley.SctpAssociation", event -> connection.equals(event.getString("connection"))
                    && "CLOSED".equals(event.getString("state")));
            assertTrue(jfr.events("parley.PeerConnectionState").stream().map(RecordedEvent::getThread)
                    .filter(Objects::nonNull).findAny().isPresent());
        }
    }
}
