package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.StreamConnection;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that an ICE-TCP link never blocks its senders on a stalled connection: frames are queued, a full queue
/// drops its oldest frames like a lossy network, and a write stalled past the timeout closes the connection.
@DisplayName("IcePath.TcpLink")
@Timeout(30)
class TcpLinkTest {
    /// A connection whose writes block until it is closed, as a TCP connection does once the peer stops reading.
    private static final class StalledConnection implements StreamConnection {
        private final CountDownLatch closed = new CountDownLatch(1);
        private final CountDownLatch writing = new CountDownLatch(1);

        @Override
        public int write(ByteBuffer source) throws IOException {
            writing.countDown();
            try {
                closed.await();
            } catch (InterruptedException exception) {
                throw new IOException(exception);
            }
            throw new IOException("closed");
        }

        @Override
        public int read(ByteBuffer destination) throws IOException {
            try {
                closed.await();
            } catch (InterruptedException exception) {
                throw new IOException(exception);
            }
            return -1;
        }

        @Override
        public boolean isOpen() {
            return closed.getCount() > 0;
        }

        @Override
        public void close() {
            closed.countDown();
        }

        @Override
        public InetSocketAddress localAddress() {
            return new InetSocketAddress(0);
        }

        @Override
        public InetSocketAddress remoteAddress() {
            return new InetSocketAddress(0);
        }
    }

    @Test
    @DisplayName("queues frames without blocking while the connection is stalled, dropping the oldest once the queue is full")
    void neverBlocksSenders() throws Exception {
        var connection = new StalledConnection();
        var now = new AtomicLong();
        var link = new IcePath.TcpLink(connection, Thread.ofVirtual().factory(), now::get, Duration.ofSeconds(30));
        try {
            link.send(ByteBuffer.allocate(1200));
            assertTrue(connection.writing.await(5, TimeUnit.SECONDS), "the writer is blocked in the first write");
            var start = System.nanoTime();
            var refused = 0;
            for (var index = 0; index < 2000; index++) {
                try {
                    link.send(ByteBuffer.allocate(1200));
                } catch (IOException exception) {
                    refused++;
                }
            }
            assertTrue(System.nanoTime() - start < Duration.ofSeconds(2).toNanos(), "sending never blocked");
            assertTrue(refused == 0, "a full queue refused " + refused + " frames instead of dropping older ones");
            assertTrue(link.droppedFrames() > 0, "a full queue dropped no frame");
        } finally {
            link.close();
        }
    }

    @Test
    @DisplayName("closes the connection once a write makes no progress for the stall timeout")
    void stallClosesConnection() throws Exception {
        var connection = new StalledConnection();
        var now = new AtomicLong();
        var link = new IcePath.TcpLink(connection, Thread.ofVirtual().factory(), now::get, Duration.ofSeconds(30));
        try {
            link.send(ByteBuffer.allocate(100));
            assertTrue(connection.writing.await(5, TimeUnit.SECONDS));
            now.addAndGet(Duration.ofSeconds(29).toNanos());
            link.send(ByteBuffer.allocate(100));
            assertTrue(connection.isOpen());
            now.addAndGet(Duration.ofSeconds(2).toNanos());
            assertThrows(IOException.class, () -> link.send(ByteBuffer.allocate(100)));
            assertFalse(connection.isOpen(), "the stalled connection was closed, which ends its reader");
            assertThrows(IOException.class, () -> link.send(ByteBuffer.allocate(100)));
        } finally {
            link.close();
        }
    }
}
