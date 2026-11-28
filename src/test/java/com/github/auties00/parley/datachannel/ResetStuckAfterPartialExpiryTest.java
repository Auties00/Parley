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

import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The peer closes a channel with a `maxPacketLifeTime` while a large message of it is part sent. The association
/// pauses the stream until that message ends, but when the message expires instead it drops it without ending the
/// pause, so the stream reset is never sent: the channel stays closing forever, and since the transport resets
/// streams one batch at a time, every channel closed after it on the association stays closing too.
@DisplayName("Stream reset after a part sent message expires")
@Timeout(90)
class ResetStuckAfterPartialExpiryTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    private final List<SctpTransport> opened = new ArrayList<>();

    @AfterEach
    void closeAll() {
        opened.forEach(SctpTransport::close);
    }

    @Test
    @DisplayName("closes the channel and every channel closed after it")
    void channelsClose() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var client = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
        var server = SctpTransport.overDatagrams(pipe[1], SctpConfig.defaults());
        opened.add(client);
        opened.add(server);
        var failure = new AtomicReference<Throwable>();
        var thread = Thread.ofVirtual().start(() -> {
            try {
                server.start(DtlsRole.SERVER, SctpConfig.DEFAULT_PORT, SctpConfig.DEFAULT_MAX_MESSAGE_SIZE, TIMEOUT);
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        client.start(DtlsRole.CLIENT, SctpConfig.DEFAULT_PORT, SctpConfig.DEFAULT_MAX_MESSAGE_SIZE, TIMEOUT);
        thread.join();
        assertNull(failure.get());
        var timed = client.createDataChannel("timed",
                DataChannelInit.reliable().withMaxPacketLifeTime(Duration.ofMillis(150)));
        var timedRemote = server.acceptDataChannel(TIMEOUT).orElseThrow();
        var other = client.createDataChannel("other", DataChannelInit.reliable());
        var otherRemote = server.acceptDataChannel(TIMEOUT).orElseThrow();
        timed.awaitOpen(TIMEOUT);
        other.awaitOpen(TIMEOUT);
        // 30 ms each way: a 250 KB message takes far longer than its lifetime to leave
        pipe[0].setDelay(Duration.ofMillis(30));
        timed.send(ByteBuffer.allocate(250_000));
        Thread.sleep(50);
        timedRemote.close();
        Thread.sleep(1000);
        // Closed once the timed channel's reset is under way: its reset waits for the one before it
        other.close();
        var otherClosed = other.awaitClosed(TIMEOUT);
        var timedClosed = timed.awaitClosed(TIMEOUT);
        assertTrue(timedClosed && otherClosed, "after the peer closed it the timed channel is " + timed.readyState()
                + ", and a channel this side closed afterwards is " + other.readyState() + " (its peer "
                + otherRemote.readyState() + ")");
    }
}
