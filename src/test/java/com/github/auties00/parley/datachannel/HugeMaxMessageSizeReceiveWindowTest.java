package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.dtls.DtlsRole;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that the SCTP receive window covers the message limit a transport announces, including `Long.MAX_VALUE`
/// (no limit), whose doubled window must saturate rather than overflow to the 5 MiB floor, where a multi-MiB message
/// exhausts the reassembly queue and aborts the association.
@DisplayName("Receive window of a transport that accepts messages of any size")
@Timeout(120)
class HugeMaxMessageSizeReceiveWindowTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    private final List<SctpTransport> opened = new ArrayList<>();

    @AfterEach
    void closeAll() {
        opened.forEach(SctpTransport::close);
    }

    @ParameterizedTest(name = "maxMessageSize {0}")
    @ValueSource(longs = {32L * 1024 * 1024, Long.MAX_VALUE})
    @DisplayName("receives an 8 MiB message within the limit it announced")
    void receivesLargeMessage(long maxMessageSize) throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var senderConfig = SctpConfig.defaults();
        var receiverConfig = SctpConfig.defaults().withMaxMessageSize(maxMessageSize);
        var client = SctpTransport.overDatagrams(pipe[0], senderConfig);
        var server = SctpTransport.overDatagrams(pipe[1], receiverConfig);
        opened.add(client);
        opened.add(server);
        var failure = new AtomicReference<Throwable>();
        var thread = Thread.ofVirtual().start(() -> {
            try {
                server.start(DtlsRole.SERVER, senderConfig.localPort(), senderConfig.maxMessageSize(), TIMEOUT);
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        // The receiver announces its limit in its description, which the sender reads as the peer's limit
        client.start(DtlsRole.CLIENT, receiverConfig.localPort(), server.localMaxMessageSize(), TIMEOUT);
        thread.join();
        assertNull(failure.get());

        var sender = client.createDataChannel("bulk", DataChannelInit.reliable());
        var receiver = server.acceptDataChannel(TIMEOUT).orElseThrow();
        assertTrue(sender.awaitOpen(TIMEOUT));
        var size = 8 * 1024 * 1024;
        assertTrue(size <= sender.maxMessageSize(), "the sender may send it: " + sender.maxMessageSize());
        assertTrue(sender.send(new DataChannelMessage.Binary(ByteBuffer.allocate(size)), TIMEOUT));

        DataChannelMessage message;
        try {
            message = receiver.receive(Duration.ofSeconds(30)).orElseThrow(
                    () -> new AssertionError("no message within 30 s"));
        } catch (java.io.IOException exception) {
            throw new AssertionError("the receiver's association failed on an 8 MiB message within its "
                    + maxMessageSize + " byte limit: " + server.state(), exception);
        }
        assertEquals(size, message.sizeBytes());
        assertEquals(SctpTransportState.CONNECTED, server.state());
    }
}
