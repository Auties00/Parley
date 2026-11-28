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
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that [SctpConfig#maxReceiveBufferedBytes()] bounds a channel that holds nothing unread too, so a single
/// message larger than the bound fails the channel instead of being kept.
@DisplayName("Receive bound and the first unread message")
@Timeout(60)
class ReceiveBoundFirstMessageTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    private final List<SctpTransport> opened = new ArrayList<>();

    @AfterEach
    void closeAll() {
        opened.forEach(SctpTransport::close);
    }

    @Test
    @DisplayName("fails the channel instead of holding a first message that takes it past its bound")
    void boundHolds() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var bound = 1_000L;
        var client = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
        var server = SctpTransport.overDatagrams(pipe[1], SctpConfig.defaults().withMaxReceiveBufferedBytes(bound));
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

        var local = client.createDataChannel("bulk", DataChannelInit.reliable());
        var remote = server.acceptDataChannel(TIMEOUT).orElseThrow();
        var events = remote.events();
        local.send(ByteBuffer.allocate(5_000));

        assertTrue(remote.awaitClosed(TIMEOUT), "the channel holds " + server.receiveBufferedAmount()
                + " bytes unread against its bound of " + bound + ": " + remote.statistics());
        var error = events.stream().takeWhile(event -> !(event instanceof DataChannelEvent.Closed))
                .filter(DataChannelEvent.Failed.class::isInstance)
                .map(DataChannelEvent.Failed.class::cast).findFirst().orElseThrow();
        assertInstanceOf(DataChannelReceiveOverflowException.class, error.cause());
        var statistics = remote.statistics();
        assertEquals(0, statistics.messagesReceived());
        assertEquals(1, statistics.messagesDropped());
        assertEquals(0, server.receiveBufferedAmount());
    }
}
