package com.github.auties00.parley.peer;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the DTMF sender of a transceiver that leaves the connection after `stop()`: its event streams and
/// listeners end then, as they would at the close of the connection, which no longer lists it.
@DisplayName("DTMF sender of a removed transceiver")
class DtmfRemovedTransceiverTest {
    @Test
    @DisplayName("ends the event streams and listeners once the stopped transceiver is removed")
    void endsOnRemoval() throws Exception {
        var a = peer();
        var b = peer();
        var stopped = a.pc().addTrack(LocalTrack.audio("one"), List.of());
        var kept = a.pc().addTrack(LocalTrack.audio("two"), List.of());
        negotiate(a, b);
        var events = stopped.dtmf().orElseThrow().events();
        var listenerEnded = new CountDownLatch(1);
        var listener = stopped.dtmf().orElseThrow().addListener(change -> {
        });
        Thread.ofVirtual().start(() -> {
            try {
                while (listener.isActive()) {
                    Thread.sleep(10);
                }
                listenerEnded.countDown();
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
            }
        });
        var transceiver = a.pc().getTransceivers().stream().filter(candidate -> candidate.sender() == stopped)
                .findFirst().orElseThrow();
        transceiver.stop();
        negotiate(a, b);
        assertFalse(a.pc().getTransceivers().contains(transceiver), "the stopped transceiver left");
        assertThrows(NoSuchElementException.class, () -> events.next(Duration.ofSeconds(2)));
        assertTrue(listenerEnded.await(5, TimeUnit.SECONDS), "the listener's stream ended");
        assertFalse(kept.dtmf().orElseThrow().events().isEnded(), "the other sender's DTMF keeps running");
        a.pc().close();
    }
}
