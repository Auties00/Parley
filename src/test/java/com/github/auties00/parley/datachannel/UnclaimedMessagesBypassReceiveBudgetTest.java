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
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Messages a peer sends on streams no channel uses are kept for a later negotiated channel within the association's
/// receive budget, and never evict a channel the application reads.
@DisplayName("Unclaimed messages and the receive budget")
@Timeout(60)
class UnclaimedMessagesBypassReceiveBudgetTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);
    private static final long BUDGET = 1024 * 1024;

    private final List<SctpTransport> opened = new ArrayList<>();

    @AfterEach
    void closeAll() {
        opened.forEach(SctpTransport::close);
    }

    private SctpTransport[] connect(SctpConfig clientConfig, SctpConfig serverConfig) throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var client = SctpTransport.overDatagrams(pipe[0], clientConfig);
        var server = SctpTransport.overDatagrams(pipe[1], serverConfig);
        opened.add(client);
        opened.add(server);
        var failure = new AtomicReference<Throwable>();
        var thread = Thread.ofVirtual().start(() -> {
            try {
                server.start(DtlsRole.SERVER, clientConfig.localPort(), TIMEOUT);
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        client.start(DtlsRole.CLIENT, serverConfig.localPort(), TIMEOUT);
        thread.join();
        if (failure.get() != null) {
            throw new AssertionError("server failed to start", failure.get());
        }
        return new SctpTransport[]{client, server};
    }

    // Waits until the server kept or dropped each of the 60 orphan messages, each costing its payload plus 128 bytes
    private static void awaitOrphans(SctpTransport server) throws InterruptedException {
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (server.receiveBufferedAmount() / 60_128 + server.unclaimedMessagesDropped() < 60
                && System.nanoTime() < deadline) {
            Thread.sleep(20);
        }
    }

    @Test
    @DisplayName("keeps messages for streams without a channel within the association's receive budget")
    void unclaimedWithinBudget() throws Exception {
        var pair = connect(SctpConfig.defaults(), SctpConfig.defaults().withMaxReceiveBufferedBytesTotal(BUDGET));
        // Four negotiated channels the server never creates, 900 KB on each in 15 messages of 60 KB (below the per-stream bound of 1 MiB)
        for (var id = 0; id < 4; id++) {
            var orphan = pair[0].createDataChannel("orphan" + id, DataChannelInit.reliable().withNegotiatedId(100 + 2 * id));
            for (var index = 0; index < 15; index++) {
                orphan.send(ByteBuffer.allocate(60_000));
            }
        }
        awaitOrphans(pair[1]);
        assertTrue(pair[1].receiveBufferedAmount() <= BUDGET, "the association holds "
                + pair[1].receiveBufferedAmount() + " bytes received but not taken, its budget is " + BUDGET);
    }

    @Test
    @DisplayName("does not evict a channel holding two short messages because of messages for streams without a channel")
    void channelNotEvictedByUnclaimed() throws Exception {
        var pair = connect(SctpConfig.defaults(), SctpConfig.defaults().withMaxReceiveBufferedBytesTotal(BUDGET));
        var local = pair[0].createDataChannel("victim", DataChannelInit.reliable());
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        for (var id = 0; id < 4; id++) {
            var orphan = pair[0].createDataChannel("orphan" + id, DataChannelInit.reliable().withNegotiatedId(100 + 2 * id));
            for (var index = 0; index < 15; index++) {
                orphan.send(ByteBuffer.allocate(60_000));
            }
        }
        awaitOrphans(pair[1]);
        // Two short messages the reader has not taken yet: 2 * 133 bytes of a 1 MiB budget
        local.send("first");
        Thread.sleep(300);
        assertEquals(DataChannelState.OPEN, local.readyState(), "the channel closed after its first message");
        local.send("second");
        Thread.sleep(300);
        assertEquals(0, pair[1].evictedChannels(), "a channel holding two short messages was evicted");
        assertEquals(new DataChannelMessage.Text("first"), remote.receive(TIMEOUT).orElseThrow());
        assertEquals(new DataChannelMessage.Text("second"), remote.receive(TIMEOUT).orElseThrow());
        assertEquals(DataChannelState.OPEN, remote.readyState());
    }
}
