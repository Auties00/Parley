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

/// Abandons a message of an ordered, partially reliable channel without message interleaving after more than 32768
/// messages, where its SSN is smaller than 0 in 16-bit serial arithmetic, and checks the FORWARD-TSN that skips it
/// leaves the receiver delivering the channel's later messages.
@DisplayName("FORWARD-TSN of an ordered stream past SSN 32768")
@Timeout(240)
class ForwardTsnHighSsnTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);
    private final List<SctpTransport> opened = new ArrayList<>();

    @AfterEach
    void closeAll() {
        opened.forEach(SctpTransport::close);
    }

    @Test
    @DisplayName("an ordered channel keeps delivering after a message it abandons past SSN 32768")
    void deliversAfterAbandonedHighSsn() throws Exception {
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
        var sender = client.createDataChannel("lossy", DataChannelInit.reliable().withMaxRetransmits(0));
        sender.awaitOpen(TIMEOUT);
        var receiver = server.acceptDataChannel(TIMEOUT).orElseThrow();
        // SSN 0 carried the DATA_CHANNEL_OPEN: user messages take SSNs 1 to 33000
        var before = 33_000;
        for (var i = 0; i < before; i++) {
            assertTrue(sender.send(new DataChannelMessage.Binary(ByteBuffer.allocate(4).putInt(0, i)), TIMEOUT));
            var message = receiver.receive(TIMEOUT);
            assertTrue(message.isPresent(), "message " + i + " was not delivered");
        }
        // The next message is lost on the path; with no retransmission allowed it is abandoned with a FORWARD-TSN
        pipe[0].setDrop(_ -> true);
        sender.send(new DataChannelMessage.Binary(ByteBuffer.allocate(4).putInt(0, -1)));
        Thread.sleep(200);
        pipe[0].setDrop(_ -> false);
        var after = 50;
        for (var i = 0; i < after; i++) {
            assertTrue(sender.send(new DataChannelMessage.Binary(ByteBuffer.allocate(4).putInt(0, before + i)), TIMEOUT));
        }
        var delivered = 0;
        while (true) {
            var message = receiver.receive(Duration.ofSeconds(5));
            if (message.isEmpty()) {
                break;
            }
            var value = ((DataChannelMessage.Binary) message.get()).value().getInt(0);
            if (value >= before) {
                delivered++;
            }
        }
        assertEquals(after, delivered, "of the " + after + " messages sent on a clean path after the abandoned one,"
                + " the receiver delivered " + delivered + "; the sender has " + sender.bufferedAmount()
                + " bytes buffered");
    }
}
