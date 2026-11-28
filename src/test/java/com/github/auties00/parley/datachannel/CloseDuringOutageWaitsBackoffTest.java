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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A channel closed while the path is down closes on both sides within seconds of the path's return, like data
/// sent into the outage: the stream reset request that closes it is retransmitted under the same 3 second backoff
/// bound as data.
@DisplayName("Channel closed during a path outage")
@Timeout(120)
class CloseDuringOutageWaitsBackoffTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);
    private final List<SctpTransport> opened = new ArrayList<>();

    @AfterEach
    void closeAll() {
        opened.forEach(SctpTransport::close);
    }

    @Test
    @DisplayName("closes on the peer within seconds of the path's return")
    void closesAfterOutage() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var config = SctpConfig.defaults();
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
        var data = client.createDataChannel("data", DataChannelInit.reliable());
        var closed = client.createDataChannel("closed", DataChannelInit.reliable());
        data.awaitOpen(TIMEOUT);
        closed.awaitOpen(TIMEOUT);
        DataChannel remoteData = null;
        DataChannel remoteClosed = null;
        for (var i = 0; i < 2; i++) {
            var accepted = server.acceptDataChannel(TIMEOUT).orElseThrow();
            if (accepted.label().equals("data")) {
                remoteData = accepted;
            } else {
                remoteClosed = accepted;
            }
        }
        pipe[0].setDrop(_ -> true);
        pipe[1].setDrop(_ -> true);
        closed.close();
        data.send("sent into the outage");
        Thread.sleep(35_000);
        assertEquals(DataChannelState.OPEN, remoteClosed.readyState());
        pipe[0].setDrop(_ -> false);
        pipe[1].setDrop(_ -> false);
        var restored = System.nanoTime();
        // the data channel's message arrives within the transport's 3 second backoff bound
        assertTrue(remoteData.receive(TIMEOUT).isPresent(), "the message sent into the outage was not delivered");
        var dataDelay = Duration.ofNanos(System.nanoTime() - restored);
        var closedOnPeer = remoteClosed.awaitClosed(TIMEOUT);
        assertTrue(closedOnPeer, "the message sent into the outage arrived " + dataDelay.toMillis()
                + " ms after the path returned, but the channel closed during the outage was still "
                + remoteClosed.readyState() + " on the peer " + TIMEOUT.toSeconds() + " s later, and "
                + closed.readyState() + " locally");
        assertTrue(closed.awaitClosed(TIMEOUT), "local channel " + closed.readyState());
    }
}
