package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.dtls.DtlsRole;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A reliable channel the peer closes delivers every message this side accepted before the peer's reset, as a
/// local close does: the answering reset waits for the queued messages to leave. Without message interleaving,
/// which no browser negotiates, resetting the stream at once would discard them.
@DisplayName("Remote close of a channel with queued messages")
@Timeout(60)
class RemoteCloseDeliversQueuedMessagesTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    private final List<SctpTransport> opened = new ArrayList<>();

    @AfterEach
    void closeAll() {
        opened.forEach(SctpTransport::close);
    }

    @Test
    @DisplayName("delivers every message this side accepted before the peer's reset")
    void queuedMessagesDelivered() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var config = SctpConfig.defaults().withMessageInterleaving(false);
        var client = SctpTransport.overDatagrams(pipe[0], config);
        var server = SctpTransport.overDatagrams(pipe[1], config);
        opened.add(client);
        opened.add(server);
        var failure = new AtomicReference<Throwable>();
        var thread = Thread.ofVirtual().start(() -> {
            try {
                server.start(DtlsRole.SERVER, SctpConfig.DEFAULT_PORT, TIMEOUT);
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        client.start(DtlsRole.CLIENT, SctpConfig.DEFAULT_PORT, TIMEOUT);
        thread.join();
        assertNull(failure.get());
        var sender = client.createDataChannel("queued", DataChannelInit.reliable());
        var receiver = server.acceptDataChannel(TIMEOUT).orElseThrow();
        sender.awaitOpen(TIMEOUT);
        pipe[0].setDelay(Duration.ofMillis(20));
        var count = 100;
        for (var index = 0; index < count; index++) {
            sender.send(ByteBuffer.allocate(20_000));
        }
        receiver.close();
        var received = 0;
        try {
            while (receiver.receive(Duration.ofSeconds(20)).isPresent()) {
                received++;
            }
        } catch (ClosedChannelException _) {
            // the end of the channel
        }
        assertTrue(sender.awaitClosed(TIMEOUT));
        assertEquals(count, sender.statistics().messagesSent());
        assertEquals(count, received, "the peer received " + received + " of the " + count
                + " messages the reliable channel accepted before the peer closed it");
    }
}
