package com.github.auties00.parley.framing;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.StreamConnection;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that [FrameWriter] enforces its stall timeout whatever the origin of its [MonotonicClock]: the clock's
/// contract makes readings meaningful only as differences, like [System#nanoTime()], whose readings may be negative,
/// and a user clock reaches the writer through the ICE agent's builder (ICE-TCP) and the TURN client (TURN over TCP).
@DisplayName("FrameWriter stall timeout under a clock with negative readings")
@Timeout(60)
class FrameWriterNegativeClockStallTest {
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

    // the origins of a hand-advanced clock: a positive one, and negative ones as System.nanoTime() may return
    @ParameterizedTest(name = "clock origin {0}")
    @ValueSource(longs = {1_000_000_000L, -1_000_000_000L, Long.MIN_VALUE / 4})
    @DisplayName("a submission after the write stalled past the timeout fails the writer")
    void stallDetectedBySubmission(long origin) throws Exception {
        var now = new AtomicLong(origin);
        var connection = new StuckConnection();
        var failed = new CountDownLatch(1);
        var writer = new FrameWriter(connection, Thread.ofVirtual().factory(), now::get,
                FrameWriter.DEFAULT_MAX_QUEUED_BYTES, Duration.ofSeconds(1), failed::countDown);
        try {
            var first = writer.acquire(100);
            first.position(100).flip();
            assertTrue(writer.submit(first));
            assertTrue(connection.writing.await(10, TimeUnit.SECONDS), "the writer never started the write");
            now.addAndGet(Duration.ofSeconds(10).toNanos());
            var second = writer.acquire(100);
            second.position(100).flip();
            assertThrows(IOException.class, () -> writer.submit(second),
                    "the write made no progress for 10 s of the clock against a 1 s stall timeout, yet the writer "
                            + "queued the next frame");
            assertTrue(failed.await(5, TimeUnit.SECONDS), "the writer never reported the failure");
        } finally {
            writer.close();
            connection.close();
        }
    }

    @ParameterizedTest(name = "clock origin {0}")
    @ValueSource(longs = {1_000_000_000L, -1_000_000_000L, Long.MIN_VALUE / 4})
    @DisplayName("after shutdownOutput() the watchdog fails a write that stalled past the timeout")
    void stallDetectedByWatchdog(long origin) throws Exception {
        var now = new AtomicLong(origin);
        var connection = new StuckConnection();
        var failed = new CountDownLatch(1);
        MonotonicClock clock = now::get;
        var writer = new FrameWriter(connection, Thread.ofVirtual().factory(), clock,
                FrameWriter.DEFAULT_MAX_QUEUED_BYTES, Duration.ofMillis(200), failed::countDown);
        try {
            var frame = writer.acquire(100);
            frame.position(100).flip();
            assertTrue(writer.submit(frame));
            assertTrue(connection.writing.await(10, TimeUnit.SECONDS), "the writer never started the write");
            now.addAndGet(Duration.ofSeconds(10).toNanos());
            writer.shutdownOutput();
            assertTrue(failed.await(5, TimeUnit.SECONDS),
                    "the write stalled for 10 s of the clock against a 200 ms stall timeout and the writer never "
                            + "failed");
        } finally {
            writer.close();
            connection.close();
        }
    }
}
