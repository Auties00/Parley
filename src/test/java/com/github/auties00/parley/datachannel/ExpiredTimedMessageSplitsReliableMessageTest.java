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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Without message interleaving, a message of a timed channel that expires after some of its fragments were sent is
/// abandoned with a placeholder TSN. That TSN must not land between the fragments of another channel's message,
/// whose fragments RFC 9260 sends with consecutive TSNs: the receiver can then never join that message, so a
/// reliable ordered channel stops delivering for good while the sender has every byte acknowledged.
@DisplayName("Expired timed message and a reliable message of another channel")
@Timeout(60)
class ExpiredTimedMessageSplitsReliableMessageTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);
    private final List<SctpTransport> opened = new ArrayList<>();

    @AfterEach
    void closeAll() {
        opened.forEach(SctpTransport::close);
    }

    @Test
    @DisplayName("a reliable ordered channel still delivers a message produced in the flush that dropped an expired one")
    void reliableMessageDelivered() throws Exception {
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
        var timed = client.createDataChannel("timed",
                DataChannelInit.reliable().withMaxPacketLifeTime(Duration.ofMillis(50)));
        var reliable = client.createDataChannel("reliable", DataChannelInit.reliable());
        timed.awaitOpen(TIMEOUT);
        reliable.awaitOpen(TIMEOUT);
        DataChannel reliableReceiver = null;
        for (var i = 0; i < 2; i++) {
            var accepted = server.acceptDataChannel(TIMEOUT).orElseThrow();
            if (accepted.label().equals("reliable")) {
                reliableReceiver = accepted;
            }
        }
        assertTrue(reliableReceiver != null);
        // A long path: the congestion window lets a few fragments out per round trip, so the timed message expires
        // part sent while the reliable one waits behind it
        pipe[0].setDelay(Duration.ofMillis(100));
        pipe[1].setDelay(Duration.ofMillis(100));
        Thread.sleep(300);
        var expected = new byte[40_000];
        for (var i = 0; i < expected.length; i++) {
            expected[i] = (byte) (i * 7);
        }
        timed.send(ByteBuffer.allocate(40_000));
        reliable.send(ByteBuffer.wrap(expected));
        reliable.send(ByteBuffer.wrap(new byte[]{1, 2, 3}));
        var first = reliableReceiver.receive(Duration.ofSeconds(15));
        assertTrue(first.isPresent(), "the reliable channel delivered nothing within 15 s, although the sender has "
                + reliable.bufferedAmount() + " bytes buffered");
        assertArrayEquals(expected, ((DataChannelMessage.Binary) first.get()).toByteArray());
        var second = reliableReceiver.receive(Duration.ofSeconds(15));
        assertTrue(second.isPresent(), "the second reliable message was not delivered");
    }
}
