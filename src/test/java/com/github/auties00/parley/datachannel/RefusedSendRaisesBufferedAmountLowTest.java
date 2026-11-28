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
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The W3C `bufferedamountlow` event reports a fall of `bufferedAmount` from above `bufferedAmountLowThreshold` to
/// at or below it. A send the association refuses because its shared send buffer is full never raised
/// `bufferedAmount`, so the rise its start recorded is taken back, and the next empty message, whose placeholder byte
/// re-arms the event, raises nothing; a send the association takes still raises the event once it drains.
@DisplayName("bufferedamountlow after a refused send")
@Timeout(60)
class RefusedSendRaisesBufferedAmountLowTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    private final List<SctpTransport> opened = new ArrayList<>();

    @AfterEach
    void closeAll() {
        opened.forEach(SctpTransport::close);
    }

    @Test
    @DisplayName("raises no event for a send the full association refused, and one for the accepted send after it")
    void noEventForRefusedSend() throws Exception {
        // One association-wide send buffer of 50,000 bytes, which one channel can fill
        var config = SctpConfig.defaults().withMaxSendBufferSize(50_000).withMaxBufferedAmount(50_000);
        var pipe = LoopbackDatagramTransport.pair();
        var client = SctpTransport.overDatagrams(pipe[0], config);
        var server = SctpTransport.overDatagrams(pipe[1], config);
        opened.add(client);
        opened.add(server);
        var failure = new AtomicReference<Throwable>();
        var thread = Thread.ofVirtual().start(() -> {
            try {
                server.start(DtlsRole.SERVER, config.localPort(), config.maxMessageSize(), TIMEOUT);
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        client.start(DtlsRole.CLIENT, config.localPort(), config.maxMessageSize(), TIMEOUT);
        thread.join();
        assertNull(failure.get());

        var filler = client.createDataChannel("filler", DataChannelInit.reliable());
        var second = client.createDataChannel("second", DataChannelInit.reliable());
        var watched = client.createDataChannel("watched", DataChannelInit.reliable());
        var events = watched.events();
        assertTrue(filler.awaitOpen(TIMEOUT) && second.awaitOpen(TIMEOUT) && watched.awaitOpen(TIMEOUT));
        for (var index = 0; index < 3; index++) {
            server.acceptDataChannel(TIMEOUT).orElseThrow();
        }
        // Let the OPEN of both channels be acknowledged, so nothing of theirs is left to drain
        assertTrue(filler.awaitBufferedAmountLow(TIMEOUT) && watched.awaitBufferedAmountLow(TIMEOUT));
        Thread.sleep(500);
        assertEquals(DataChannelEvent.Opened.class, events.next(TIMEOUT).orElseThrow().getClass());
        // An empty message on the idle channel raises nothing, as it should
        watched.send("");
        assertFalse(events.next(Duration.ofSeconds(1)).isPresent(), "an empty message on an idle channel raised an event");

        // The path stalls, and two channels fill the association's send buffer: each channel may buffer as much as
        // the association, so the second takes it past its limit
        var stalled = new AtomicBoolean(true);
        pipe[0].setDrop(_ -> stalled.get());
        for (var channel : List.of(filler, second)) {
            try {
                while (true) {
                    channel.send(ByteBuffer.allocate(10_000));
                }
            } catch (DataChannelBufferFullException expected) {
                // this channel's buffer, or the association's, is full
            }
        }
        // The watched channel's own buffer is empty, but the association refuses its message
        assertThrows(DataChannelBufferFullException.class, () -> watched.send(ByteBuffer.allocate(1_000)));
        assertEquals(0, watched.bufferedAmount(), "the refused message was never buffered");

        // The path returns and the filler drains
        stalled.set(false);
        assertTrue(filler.awaitBufferedAmountLow(TIMEOUT) && second.awaitBufferedAmountLow(TIMEOUT));
        Thread.sleep(500);

        // An empty message adds nothing to bufferedAmount
        watched.send("");
        Thread.sleep(1000);
        assertEquals(0, watched.bufferedAmount());
        var raised = events.next(Duration.ofSeconds(2));
        assertFalse(raised.isPresent(), "the watched channel's bufferedAmount never rose above its threshold of 0, "
                + "yet it raised " + raised.orElse(null));

        // A message the association takes rises above the threshold, and its fall is still reported
        watched.send(ByteBuffer.allocate(1_000));
        assertEquals(DataChannelEvent.BufferedAmountLow.class, events.next(TIMEOUT).orElseThrow().getClass());
    }
}
