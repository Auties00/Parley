package com.github.auties00.parley.it;

import com.github.auties00.parley.datachannel.DataChannel;
import com.github.auties00.parley.datachannel.DataChannelMessage;
import com.github.auties00.parley.dtls.DtlsState;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static com.github.auties00.parley.it.Loopback.connect;
import static com.github.auties00.parley.it.Loopback.peer;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The close of a peer connection whose selected pair is ICE-TCP while both sides still send on a data channel: the
/// other side must learn of it from the goodbye (DTLS `close_notify`, SCTP `ABORT`), not from consent expiry.
@DisplayName("ICE-TCP close under load")
@Timeout(300)
class IceTcpCloseTest {
    /// How long the other side may take to see the close; consent expiry, the fallback, takes tens of seconds.
    private static final Duration PROMPT = Duration.ofSeconds(3);

    /// The connections run on virtual threads, the default: on Windows two virtual threads parked on one socket can
    /// lose a wakeup, which the platform writer thread of each ICE-TCP link avoids, so this test also guards that.
    private static final ThreadFactory THREADS = Thread.ofVirtual().name("tcp-close-", 0).factory();

    @Test
    @DisplayName("ends the remote DTLS transport and data channel promptly when one side closes while both send")
    void closeWhileBothSend() throws Exception {
        // 12 runs: closing over unread inbound frames reset the connection and lost the goodbye within the first runs
        for (var run = 0; run < 12; run++) {
            var stackA = LoopbackOnlyStack.create(THREADS);
            var stackB = LoopbackOnlyStack.create(THREADS);
            // every UDP datagram is dropped, so the selected pair is ICE-TCP
            stackA.setLoss(1.0, 0);
            stackB.setLoss(1.0, 0);
            try (var a = peer(builder -> builder.networkStack(stackA).threadFactory(THREADS).tcpCandidates(true));
                 var b = peer(builder -> builder.networkStack(stackB).threadFactory(THREADS).tcpCandidates(true))) {
                var remote = new CompletableFuture<DataChannel>();
                b.pc.addListener(event -> {
                    if (event instanceof PeerConnectionEvent.RemoteDataChannel(var channel)) {
                        remote.complete(channel);
                    }
                });
                var local = a.pc.createDataChannel("load");
                connect(a, b);
                assertTrue(local.awaitOpen(Loopback.TIMEOUT), "run " + run + ": the channel opens");
                var other = remote.get(Loopback.TIMEOUT.toSeconds(), TimeUnit.SECONDS);
                assertTrue(other.awaitOpen(Loopback.TIMEOUT), "run " + run + ": the remote channel opens");
                var stop = new AtomicBoolean();
                var senders = new Thread[]{sender(local, stop), sender(other, stop), reader(local, stop), reader(other, stop)};
                try {
                    Thread.sleep(50);
                    a.close();
                    var dtls = b.pc.sctp().orElseThrow().transport();
                    var deadline = System.nanoTime() + PROMPT.toNanos();
                    while (dtls.state() == DtlsState.CONNECTED && System.nanoTime() < deadline) {
                        Thread.sleep(5);
                    }
                    assertTrue(dtls.state() != DtlsState.CONNECTED,
                            "run " + run + ": the remote DTLS transport is still connected " + PROMPT + " after the close");
                    assertTrue(other.awaitClosed(PROMPT),
                            "run " + run + ": the remote channel is still " + other.readyState() + " " + PROMPT + " after the close");
                } finally {
                    stop.set(true);
                    b.close();
                    for (var thread : senders) {
                        thread.join(Duration.ofSeconds(10));
                    }
                }
            }
        }
    }

    /// {@return a thread sending 1100-byte messages on `channel` until `stop` or the channel fails}
    private static Thread sender(DataChannel channel, AtomicBoolean stop) {
        return Thread.ofVirtual().start(() -> {
            var payload = new byte[1100];
            try {
                while (!stop.get()) {
                    channel.send(new DataChannelMessage.Binary(ByteBuffer.wrap(payload)), Duration.ofSeconds(1));
                }
            } catch (Exception _) {
                // the channel closed under the sender
            }
        });
    }

    /// {@return a thread reading `channel` until `stop` or the channel ends}
    private static Thread reader(DataChannel channel, AtomicBoolean stop) {
        return Thread.ofVirtual().start(() -> {
            try {
                while (!stop.get()) {
                    channel.receive(Duration.ofMillis(100));
                }
            } catch (Exception _) {
                // the channel ended
            }
        });
    }
}
