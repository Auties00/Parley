package com.github.auties00.parley.mdns;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the reading threads of [MdnsResponder] and [MdnsResolver] when a socket that is still open fails a
/// receive, as an endpoint does when it cannot rebind after an interrupt: a transient failure must not end the
/// thread, and a socket that never reads again must close the responder rather than leave it handing out names.
@DisplayName("mDNS read failures")
class MdnsReadFailureTest {
    private static final ThreadFactory THREADS = Thread.ofVirtual().name("mdns-read-failure-", 0).factory();

    /// {@return a channel whose first `failures` receives fail while it stays open, then behave as `channel`}
    private static MdnsChannel failing(MdnsChannel channel, int failures) {
        var left = new AtomicInteger(failures);
        return new MdnsChannel() {
            @Override
            public InetSocketAddress group() {
                return channel.group();
            }

            @Override
            public void send(ByteBuffer message, InetSocketAddress target) throws IOException {
                channel.send(message, target);
            }

            @Override
            public InetSocketAddress receive(ByteBuffer destination) throws IOException {
                if (left.getAndUpdate(count -> Math.max(0, count - 1)) > 0) {
                    throw new IOException("cannot rebind");
                }
                return channel.receive(destination);
            }

            @Override
            public int localPort() {
                return channel.localPort();
            }

            @Override
            public void close() {
                channel.close();
            }
        };
    }

    @Test
    @DisplayName("a responder and a resolver keep reading after a receive fails once")
    void transientFailure() throws Exception {
        var link = new MemoryMdnsLink();
        try (var responder = new MdnsResponder(failing(link.channel("10.0.0.2", 5353), 1), THREADS);
             var resolver = new MdnsResolver(failing(link.channel("10.0.0.3", 50000), 1), THREADS)) {
            var address = InetAddress.ofLiteral("192.168.1.20");
            var name = responder.register(address);
            assertEquals(Optional.of(address), resolver.resolve(name, Duration.ofSeconds(5)));
        }
    }

    @Test
    @DisplayName("a responder whose only socket never reads again closes and refuses new names")
    void permanentFailure() throws Exception {
        var link = new MemoryMdnsLink();
        try (var responder = new MdnsResponder(failing(link.channel("10.0.0.2", 5353), Integer.MAX_VALUE),
                THREADS)) {
            var deadline = System.nanoTime() + Duration.ofSeconds(20).toNanos();
            while (true) {
                try {
                    responder.register(InetAddress.ofLiteral("192.168.1.21"));
                } catch (IllegalStateException expected) {
                    break;
                }
                assertTrue(System.nanoTime() < deadline, "the responder still hands out names");
                Thread.sleep(100);
            }
            assertThrows(IllegalStateException.class, () -> responder.register(InetAddress.ofLiteral("10.1.1.1")));
        }
    }
}
