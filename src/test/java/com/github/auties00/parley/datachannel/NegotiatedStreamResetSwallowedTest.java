package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.dtls.DtlsRole;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A negotiated channel the peer re-creates and closes on the same stream while this side's previous channel on it
/// is still finishing its close (this side's answering reset not confirmed yet, here because the peer's
/// RE-CONFIG response was lost) must be closed like any other: the peer's second stream reset is answered, and the
/// message the peer sent on its closed channel is not handed to the next channel this side creates on the stream.
@DisplayName("Negotiated stream reset during the previous channel's close")
@Timeout(60)
class NegotiatedStreamResetSwallowedTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    /// The SCTP chunk type of RE-CONFIG (RFC 6525 section 3.1).
    private static final int RE_CONFIG = 130;

    /// The parameter type of a Re-configuration Response (RFC 6525 section 4.4).
    private static final int RECONFIGURATION_RESPONSE = 16;

    private final List<SctpTransport> opened = new ArrayList<>();

    @AfterEach
    void closeAll() {
        opened.forEach(SctpTransport::close);
    }

    @Test
    @DisplayName("answers the peer's second reset of the stream and keeps its message from the next channel")
    void secondResetAnswered() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var dropResponse = new AtomicBoolean();
        // Loses the first RE-CONFIG response the client sends once armed: the one that confirms the server's
        // answering reset of the first channel, so the server's channel stays CLOSING until it retransmits
        pipe[0].setDatagramDrop((_, datagram) -> dropResponse.get() && carriesReconfigResponse(datagram)
                && dropResponse.compareAndSet(true, false));
        var client = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
        var server = SctpTransport.overDatagrams(pipe[1], SctpConfig.defaults());
        opened.add(client);
        opened.add(server);
        var failure = new AtomicReference<Throwable>();
        var thread = Thread.ofVirtual().start(() -> {
            try {
                server.start(DtlsRole.SERVER, SctpConfig.DEFAULT_PORT, 0, TIMEOUT);
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        client.start(DtlsRole.CLIENT, SctpConfig.DEFAULT_PORT, 0, TIMEOUT);
        thread.join();
        assertNull(failure.get());

        var init = DataChannelInit.reliable().withNegotiatedId(2);
        var clientFirst = client.createDataChannel("first", init);
        var serverFirst = server.createDataChannel("first", init);
        clientFirst.send("hello");
        assertEquals(new DataChannelMessage.Text("hello"), serverFirst.receive(TIMEOUT).orElseThrow());

        dropResponse.set(true);
        clientFirst.close();
        assertTrue(clientFirst.awaitClosed(TIMEOUT), "the client's first channel did not close");

        // The client's side of the stream is free: it negotiates the next channel on it, sends on it and closes it
        var clientSecond = client.createDataChannel("second", init);
        var failures = new CopyOnWriteArrayList<DataChannelEvent>();
        clientSecond.addListener(event -> {
            if (event instanceof DataChannelEvent.Failed) {
                failures.add(event);
            }
        });
        clientSecond.send("sent on a channel the client closed");
        clientSecond.close();

        assertTrue(serverFirst.awaitClosed(TIMEOUT), "the server's first channel did not close");
        assertTrue(clientSecond.awaitClosed(Duration.ofSeconds(8)) && failures.isEmpty(),
                "the server never answered the reset of the client's second channel: " + clientSecond.readyState()
                        + ", failures " + failures);

        // The server negotiates its side of a channel on the stream only now: the client's closed channel's message
        // is not its
        DataChannel serverNext = null;
        for (var attempt = 0; attempt < 500 && serverNext == null; attempt++) {
            try {
                serverNext = server.createDataChannel("next", init);
            } catch (SctpTransportException inUse) {
                Thread.sleep(10);
            }
        }
        assertTrue(serverNext != null, "the server could not create a channel on the stream");
        Optional<DataChannelMessage> leftover = serverNext.receive(Duration.ofMillis(500));
        assertTrue(leftover.isEmpty(), "the server's new channel received " + leftover.orElse(null)
                + ", sent on the client's channel the client had closed");
    }

    /// {@return whether an SCTP packet carries a RE-CONFIG chunk whose first parameter is a Re-configuration Response}
    private static boolean carriesReconfigResponse(ByteBuffer packet) {
        var offset = packet.position() + 12;
        while (offset + 4 <= packet.limit()) {
            var type = packet.get(offset) & 0xFF;
            var length = packet.getShort(offset + 2) & 0xFFFF;
            if (length < 4) {
                return false;
            }
            if (type == RE_CONFIG && length >= 8 && (packet.getShort(offset + 4) & 0xFFFF) == RECONFIGURATION_RESPONSE) {
                return true;
            }
            offset += (length + 3) & ~3;
        }
        return false;
    }
}
