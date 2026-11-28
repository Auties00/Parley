package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.dtls.DtlsRole;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Closing the transport discards the messages kept for streams without a channel, but
/// [SctpTransport#receiveBufferedAmount()] keeps counting them: no channel holds anything, yet the transport reports
/// the discarded bytes as received and not taken.
@DisplayName("Receive buffered amount after close")
@Timeout(60)
class ReceiveBufferedAmountKeepsDiscardedUnclaimedTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    private final List<SctpTransport> opened = new ArrayList<>();

    @AfterEach
    void closeAll() {
        opened.forEach(SctpTransport::close);
    }

    @Test
    @DisplayName("counts nothing once the close discarded the messages kept for streams without a channel")
    void closeReleasesUnclaimed() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var client = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
        var server = SctpTransport.overDatagrams(pipe[1], SctpConfig.defaults());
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
        assertEquals(null, failure.get());
        // A negotiated channel the server never creates: its messages wait on the server for that channel
        var early = client.createDataChannel("early", DataChannelInit.reliable().withNegotiatedId(9));
        early.send("kept until a channel claims the stream");
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (server.receiveBufferedAmount() == 0 && System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
        assertTrue(server.receiveBufferedAmount() > 0, "the message never arrived");
        server.close();
        assertEquals(SctpTransportState.CLOSED, server.state());
        assertEquals(0, server.receiveBufferedAmount(),
                "the closed transport still counts the messages its close discarded");
    }
}
