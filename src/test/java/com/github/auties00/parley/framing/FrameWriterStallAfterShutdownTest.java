package com.github.auties00.parley.framing;

import com.github.auties00.parley.net.MonotonicClock;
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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that [FrameWriter#shutdownOutput()] keeps enforcing the stall timeout on the frames still queued, although
/// no later submission can detect the stall.
@DisplayName("FrameWriter stall timeout after shutdownOutput()")
@Timeout(60)
class FrameWriterStallAfterShutdownTest {
    /// A connection whose writes block until it is closed.
    private static final class StuckConnection implements StreamConnection {
        final CountDownLatch writing = new CountDownLatch(1);
        final CountDownLatch closed = new CountDownLatch(1);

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
            throw new IOException("not read");
        }

        @Override
        public boolean isOpen() {
            return closed.getCount() != 0;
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
    @DisplayName("a queued frame whose write stalls past the timeout after shutdownOutput() fails the writer")
    void stallAfterShutdownFails() throws Exception {
        var connection = new StuckConnection();
        var failed = new CountDownLatch(1);
        var writer = new FrameWriter(connection, Thread.ofVirtual().factory(), MonotonicClock.system(),
                FrameWriter.DEFAULT_MAX_QUEUED_BYTES, Duration.ofMillis(200), failed::countDown);
        try {
            var frame = writer.acquire(100);
            frame.position(100).flip();
            assertTrue(writer.submit(frame));
            assertTrue(connection.writing.await(10, TimeUnit.SECONDS), "the writer never started the write");
            writer.shutdownOutput();
            assertTrue(failed.await(5, TimeUnit.SECONDS),
                    "the write stalled for 5 s against a 200 ms stall timeout and the writer never failed");
            assertEquals(0, connection.closed.getCount(), "the connection was closed");
        } finally {
            writer.close();
            connection.close();
        }
    }
}
