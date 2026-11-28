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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// [DataChannel#awaitBufferedAmountLow(Duration)] is documented to block until [DataChannel#bufferedAmount()] is at
/// or below the threshold, and `bufferedAmount()` leaves out the placeholder byte of an empty message and the
/// channel's own `DATA_CHANNEL_OPEN`. The wait reads the stream's raw buffered amount instead, so on an association
/// whose congestion window is full it times out while `bufferedAmount()` is 0 and the threshold is 0.
@DisplayName("awaitBufferedAmountLow and the bytes bufferedAmount leaves out")
@Timeout(60)
class AwaitBufferedAmountLowCountsUncountedBytesTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    private final List<SctpTransport> opened = new ArrayList<>();

    @AfterEach
    void closeAll() {
        opened.forEach(SctpTransport::close);
    }

    private SctpTransport[] connectedPair(LoopbackDatagramTransport[] pipe) throws Exception {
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
        return new SctpTransport[]{client, server};
    }

    @Test
    @DisplayName("returns at once after an empty message, which bufferedAmount does not count")
    void emptyMessage() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var pair = connectedPair(pipe);
        var bulk = pair[0].createDataChannel("bulk", DataChannelInit.reliable());
        var quiet = pair[0].createDataChannel("quiet", DataChannelInit.reliable());
        pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        var remoteQuiet = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        // The peer's first message acknowledges the channel, so it is past its DATA_CHANNEL_OPEN
        remoteQuiet.send("ack");
        assertTrue(quiet.receive(TIMEOUT).isPresent());

        // The path stalls and another channel fills the congestion window, so nothing more leaves
        pipe[0].setDrop(_ -> true);
        pipe[1].setDrop(_ -> true);
        for (var index = 0; index < 20; index++) {
            bulk.send(new DataChannelMessage.Binary(ByteBuffer.allocate(50_000)));
        }
        quiet.send("");
        assertEquals(0, quiet.bufferedAmount(), "an empty message adds nothing to bufferedAmount");
        assertEquals(0, quiet.bufferedAmountLowThreshold());

        var start = System.nanoTime();
        var low = quiet.awaitBufferedAmountLow(Duration.ofSeconds(2));
        var waited = Duration.ofNanos(System.nanoTime() - start);
        assertTrue(low && waited.compareTo(Duration.ofMillis(500)) < 0,
                "bufferedAmount() was " + quiet.bufferedAmount() + ", at the threshold 0, yet the wait returned "
                        + low + " after " + waited.toMillis() + " ms");
    }

    @Test
    @DisplayName("returns at once for a channel whose DATA_CHANNEL_OPEN, which bufferedAmount does not count, waits")
    void openWaiting() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var pair = connectedPair(pipe);
        var bulk = pair[0].createDataChannel("bulk", DataChannelInit.reliable());
        pair[1].acceptDataChannel(TIMEOUT).orElseThrow();

        pipe[0].setDrop(_ -> true);
        pipe[1].setDrop(_ -> true);
        for (var index = 0; index < 20; index++) {
            bulk.send(new DataChannelMessage.Binary(ByteBuffer.allocate(50_000)));
        }
        var late = pair[0].createDataChannel("late", DataChannelInit.reliable());
        assertTrue(late.awaitOpen(TIMEOUT));
        assertEquals(0, late.bufferedAmount(), "the DATA_CHANNEL_OPEN is not part of bufferedAmount");

        var start = System.nanoTime();
        var low = late.awaitBufferedAmountLow(Duration.ofSeconds(2));
        var waited = Duration.ofNanos(System.nanoTime() - start);
        assertTrue(low && waited.compareTo(Duration.ofMillis(500)) < 0,
                "bufferedAmount() was " + late.bufferedAmount() + ", at the threshold 0, yet the wait returned "
                        + low + " after " + waited.toMillis() + " ms");
    }
}
