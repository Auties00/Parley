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
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The bookkeeping behind the association's receive budget: a reader that takes each message as it arrives leaves the
/// set of channels the budget may evict untouched, and a closed channel leaves that set once its unread messages are
/// taken. Messages are handed to the channel through the delivery's own entry point, so no SCTP or DTLS work runs.
@DisplayName("Data channel receive holders")
@Timeout(60)
class DataChannelReceiveHoldersTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    private final List<SctpTransport> opened = new ArrayList<>();

    @AfterEach
    void closeAll() {
        opened.forEach(SctpTransport::close);
    }

    private SctpTransport[] connect() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var client = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
        var server = SctpTransport.overDatagrams(pipe[1], SctpConfig.defaults());
        opened.add(client);
        opened.add(server);
        var failure = new AtomicReference<Throwable>();
        var thread = Thread.ofVirtual().start(() -> {
            try {
                server.start(DtlsRole.SERVER, SctpConfig.defaults().localPort(), TIMEOUT);
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        client.start(DtlsRole.CLIENT, SctpConfig.defaults().localPort(), TIMEOUT);
        thread.join();
        if (failure.get() != null) {
            throw new AssertionError("server failed to start", failure.get());
        }
        return new SctpTransport[]{client, server};
    }

    @SuppressWarnings("unchecked")
    private static Set<DataChannel> holders(SctpTransport transport) throws ReflectiveOperationException {
        var field = SctpTransport.class.getDeclaredField("holders");
        field.setAccessible(true);
        return (Set<DataChannel>) field.get(transport);
    }

    @Test
    @DisplayName("keeps an open channel whose reader drains each message as it arrives in the set")
    void drainingReaderKeepsItsEntry() throws Exception {
        var pair = connect();
        var channel = pair[1].createDataChannel("drain", DataChannelInit.reliable().withNegotiatedId(3));
        var batch = List.of(new ReceivedMessage(new DataChannelMessage.Binary(ByteBuffer.allocate(64)), 64));
        var holders = holders(pair[1]);
        assertFalse(holders.contains(channel));
        for (var i = 0; i < 1_000; i++) {
            channel.deliver(batch);
            assertTrue(holders.contains(channel));
            channel.receive();
            // An entry removed on every drain is inserted again, a new map node, by the next message
            assertTrue(holders.contains(channel), "the drained channel left the set after message " + i);
        }
        assertEquals(1, holders.size());
    }

    @Test
    @DisplayName("forgets a closed channel once its unread messages are taken, and one closed drained at once")
    void closedChannelLeaves() throws Exception {
        var pair = connect();
        var unread = pair[1].createDataChannel("unread", DataChannelInit.reliable().withNegotiatedId(5));
        var drained = pair[1].createDataChannel("drained", DataChannelInit.reliable().withNegotiatedId(7));
        var message = new ReceivedMessage(new DataChannelMessage.Binary(ByteBuffer.allocate(8)), 8);
        unread.deliver(List.of(message, message));
        drained.deliver(List.of(message));
        drained.receive();
        var holders = holders(pair[1]);
        assertTrue(holders.contains(unread));
        assertTrue(holders.contains(drained));
        unread.fail(new java.io.IOException("closed by the test"), java.util.OptionalInt.empty());
        drained.fail(new java.io.IOException("closed by the test"), java.util.OptionalInt.empty());
        assertEquals(DataChannelState.CLOSED, unread.readyState());
        assertFalse(holders.contains(drained), "a closed, drained channel stays referenced");
        assertTrue(holders.contains(unread), "a closed channel with unread messages escapes the budget");
        unread.receive();
        assertTrue(holders.contains(unread));
        unread.receive();
        assertFalse(holders.contains(unread), "a closed channel stays referenced after its last message is taken");
    }
}
