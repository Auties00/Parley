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

import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// An ordered channel with a `maxPacketLifeTime` keeps delivering after large messages expire with some of their
/// fragments sent: the association must abandon each such message with a FORWARD-TSN, or the receiver waits forever
/// for its end and holds every later message of the channel. No packet is lost on the path.
@DisplayName("Timed ordered channel after an expiry")
@Timeout(90)
class TimedOrderedChannelStallsAfterExpiryTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    private final List<SctpTransport> opened = new ArrayList<>();

    @AfterEach
    void closeAll() {
        opened.forEach(SctpTransport::close);
    }

    @ParameterizedTest(name = "interleaving {0}")
    @ValueSource(booleans = {false, true})
    @DisplayName("delivers a message sent after the expired ones on a lossless path")
    void deliversAfterExpiry(boolean interleaving) throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var config = SctpConfig.defaults().withMessageInterleaving(interleaving);
        var client = SctpTransport.overDatagrams(pipe[0], config);
        var server = SctpTransport.overDatagrams(pipe[1], config);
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
        var local = client.createDataChannel("timed",
                DataChannelInit.reliable().withMaxPacketLifeTime(Duration.ofMillis(100)));
        var remote = server.acceptDataChannel(TIMEOUT).orElseThrow();
        local.awaitOpen(TIMEOUT);
        // 20 ms each way: the 100 KB messages take longer than their lifetime to leave, so most expire part sent
        pipe[0].setDelay(Duration.ofMillis(20));
        for (var index = 0; index < 100; index++) {
            local.send(new DataChannelMessage.Binary(ByteBuffer.allocate(100_000)), TIMEOUT);
        }
        Thread.sleep(2000);
        local.send("after");
        var before = 0;
        while (true) {
            var message = remote.receive(TIMEOUT);
            assertTrue(message.isPresent(), "the message sent after the expired ones never arrived (" + before
                    + " of the 100 arrived before it)");
            if (message.get() instanceof DataChannelMessage.Text) {
                break;
            }
            before++;
        }
    }
}
