package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.media.Priority;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A data channel's [Priority] weighs its share of the SCTP association also when message interleaving (RFC 8260) is
/// not negotiated, which no browser does.
@DisplayName("Data channel priority without message interleaving")
@Timeout(120)
class DataChannelPriorityWithoutInterleavingTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    private final List<SctpTransport> opened = new ArrayList<>();

    @AfterEach
    void closeAll() {
        opened.forEach(SctpTransport::close);
    }

    @Test
    @DisplayName("gives a high priority channel four times the share of a low priority one")
    void highGetsTheLargerShare() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        // The peer does not support I-DATA, as Chrome and Firefox do not
        var client = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
        var server = SctpTransport.overDatagrams(pipe[1], SctpConfig.defaults().withMessageInterleaving(false));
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
        assertFalse(client.messageInterleaving());
        var low = client.createDataChannel("low", DataChannelInit.reliable().withPriority(Priority.LOW));
        var lowRemote = server.acceptDataChannel(TIMEOUT).orElseThrow();
        var high = client.createDataChannel("high", DataChannelInit.reliable().withPriority(Priority.HIGH));
        var highRemote = server.acceptDataChannel(TIMEOUT).orElseThrow();
        low.awaitOpen(TIMEOUT);
        high.awaitOpen(TIMEOUT);
        // Both channels queue their backlog while the path is held, so the scheduler alone decides who goes first
        var held = new AtomicBoolean(true);
        pipe[0].setDrop(_ -> held.get());
        var count = 200;
        for (var index = 0; index < count; index++) {
            low.send(ByteBuffer.allocate(10_000));
            high.send(ByteBuffer.allocate(10_000));
        }
        Thread.sleep(200);
        held.set(false);
        pipe[0].setDelay(Duration.ofMillis(10));
        var lowReceived = new AtomicInteger();
        var reader = Thread.ofVirtual().start(() -> {
            try {
                while (lowRemote.receive(Duration.ofSeconds(30)).isPresent()) {
                    lowReceived.incrementAndGet();
                }
            } catch (Exception _) {
                // the transport closed
            }
        });
        for (var index = 0; index < count; index++) {
            highRemote.receive(Duration.ofSeconds(60)).orElseThrow();
        }
        var lowWhenHighDone = lowReceived.get();
        reader.interrupt();
        // With weights 1024 and 256 the low channel has sent about a quarter of its backlog when the high one is done
        assertTrue(lowWhenHighDone < count / 2, "the low priority channel delivered " + lowWhenHighDone + " of "
                + count + " messages by the time the high priority one delivered all of its own");
    }
}
