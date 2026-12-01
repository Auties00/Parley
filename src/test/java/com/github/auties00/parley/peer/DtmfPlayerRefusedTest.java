package com.github.auties00.parley.peer;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicBoolean;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// Covers an insertion whose tone player the configured thread factory refuses to create.
@DisplayName("DTMF player refused")
class DtmfPlayerRefusedTest {
    @Test
    @DisplayName("throws OperationErrorException and queues no tone when the factory refuses the player thread")
    void refused() {
        var refuse = new AtomicBoolean();
        var virtual = Thread.ofVirtual().factory();
        ThreadFactory factory = task -> refuse.get() ? null : virtual.newThread(task);
        var a = peer(builder -> builder.threadFactory(factory));
        var sender = a.pc().addTrack(LocalTrack.audio("mic"), List.of());
        negotiate(a, peer());
        Peers.connected(a);
        var dtmf = sender.dtmf().orElseThrow();
        refuse.set(true);
        try {
            assertThrows(OperationErrorException.class, () -> dtmf.insertDtmf("12"));
        } finally {
            refuse.set(false);
        }
        assertEquals("", dtmf.toneBuffer());
    }
}
