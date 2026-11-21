package com.github.auties00.parley.framing;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.StreamConnection;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the buffer recycling, the drop policy and the closes of [FrameWriter]: a queue that filled up while the connection was blocked is refilled,
/// once drained, from the buffers it held, so the allocation of a flow does not depend on how the sender and the
/// writer thread interleave.
class FrameWriterTest {
    @Test
    @DisplayName("reuses every buffer of a drained deep queue of media-sized frames")
    void drainedQueueReused() throws Exception {
        var released = new CountDownLatch(1);
        var connection = new BlockingConnection(released);
        var writer = new FrameWriter(connection, Thread.ofVirtual().factory(), MonotonicClock.system(),
                FrameWriter.DEFAULT_MAX_QUEUED_BYTES, Duration.ofMinutes(1), () -> {
                });
        try {
            // 400 frames of 1200 bytes fill most of the default queue; the old pool kept 64 buffers.
            var frames = 400;
            Set<ByteBuffer> submitted = Collections.newSetFromMap(new IdentityHashMap<>());
            for (var i = 0; i < frames; i++) {
                var frame = writer.acquire(1200);
                frame.position(1200).flip();
                submitted.add(frame);
                assertTrue(writer.submit(frame), "frame " + i + " was dropped");
            }
            assertEquals(frames, submitted.size());
            released.countDown();
            var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
            while (writer.queuedBytes() > 0) {
                assertTrue(System.nanoTime() < deadline, "the writer did not drain");
                Thread.sleep(1);
            }
            var reused = 0;
            for (var i = 0; i < frames; i++) {
                if (submitted.contains(writer.acquire(1200))) {
                    reused++;
                }
            }
            assertEquals(frames, reused, "buffers allocated anew after the queue drained");
        } finally {
            writer.close();
        }
    }

    @Test
    @DisplayName("keeps reusing a larger buffer for frames above the media size")
    void largeFrameReused() throws Exception {
        var connection = new BlockingConnection(new CountDownLatch(0));
        var writer = new FrameWriter(connection, Thread.ofVirtual().factory(), MonotonicClock.system(),
                FrameWriter.DEFAULT_MAX_QUEUED_BYTES, Duration.ofMinutes(1), () -> {
                });
        try {
            var frame = writer.acquire(4000);
            frame.position(4000).flip();
            assertTrue(writer.submit(frame));
            var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
            while (writer.queuedBytes() > 0) {
                assertTrue(System.nanoTime() < deadline, "the writer did not drain");
                Thread.sleep(1);
            }
            assertTrue(writer.acquire(3000) == frame, "the large buffer was not reused");
        } finally {
            writer.close();
        }
    }

    @Test
    @DisplayName("shutdownOutput() returns at once, writes the queued frames, then ends the output")
    void shutdownWritesThenEnds() throws Exception {
        var released = new CountDownLatch(1);
        var connection = new GatedConnection(released);
        var writer = new FrameWriter(connection, Thread.ofVirtual().factory(), MonotonicClock.system(),
                FrameWriter.DEFAULT_MAX_QUEUED_BYTES, Duration.ofMinutes(1), () -> {
                });
        try {
            for (var i = 0; i < 20; i++) {
                var frame = writer.acquire(100);
                frame.position(100).flip();
                assertTrue(writer.submit(frame));
            }
            assertTrue(connection.writing.await(10, TimeUnit.SECONDS), "the writer never took the first frame");
            // the first write stays blocked until the latch opens, so a shutdownOutput() that waited for the queued
            // frames would never return: the bound only turns that hang into a failure
            assertTimeoutPreemptively(Duration.ofSeconds(30), writer::shutdownOutput,
                    "shutdownOutput() waited for the writes");
            assertEquals(0, connection.written.get(), "a frame was written while the connection was blocked");
            assertEquals(1, connection.outputEnded.getCount(), "the output ended before the queued frames were written");
            var late = writer.acquire(10);
            late.position(10).flip();
            assertThrows(IOException.class, () -> writer.submit(late));
            released.countDown();
            assertTrue(connection.outputEnded.await(10, TimeUnit.SECONDS), "the output never ended");
            assertEquals(20 * 100, connection.writtenAtEnd, "the output ended before every queued frame was written");
        } finally {
            released.countDown();
            writer.close();
        }
    }

    @Test
    @DisplayName("close() after shutdownOutput() discards what is still queued and leaves the output open")
    void closeAfterShutdownDiscards() throws Exception {
        var released = new CountDownLatch(1);
        var connection = new BlockingConnection(released);
        var writer = new FrameWriter(connection, Thread.ofVirtual().factory(), MonotonicClock.system(),
                FrameWriter.DEFAULT_MAX_QUEUED_BYTES, Duration.ofMinutes(1), () -> {
                });
        for (var i = 0; i < 3; i++) {
            var frame = writer.acquire(100);
            frame.position(100).flip();
            assertTrue(writer.submit(frame));
        }
        writer.shutdownOutput();
        writer.close();
        assertEquals(0, writer.queuedBytes());
        released.countDown();
        Thread.sleep(50);
        assertTrue(!connection.outputEnded, "the output ended although frames were discarded");
    }

    @Test
    @DisplayName("close() still discards the queued frames")
    void plainCloseDiscards() throws Exception {
        var released = new CountDownLatch(1);
        var connection = new BlockingConnection(released);
        var writer = new FrameWriter(connection, Thread.ofVirtual().factory(), MonotonicClock.system(),
                FrameWriter.DEFAULT_MAX_QUEUED_BYTES, Duration.ofMinutes(1), () -> {
                });
        for (var i = 0; i < 3; i++) {
            var frame = writer.acquire(100);
            frame.position(100).flip();
            assertTrue(writer.submit(frame));
        }
        writer.close();
        assertEquals(0, writer.queuedBytes());
        released.countDown();
    }

    @Test
    @DisplayName("a full queue drops its oldest frames, so the goodbye submitted just before shutdownOutput() is written")
    void fullQueueDropsOldest() throws Exception {
        var released = new CountDownLatch(1);
        var connection = new RecordingConnection(released);
        // 1000 bytes: the first frame is taken by the blocked write, nine more fill the queue
        var writer = new FrameWriter(connection, Thread.ofVirtual().factory(), MonotonicClock.system(), 1000,
                Duration.ofMinutes(1), () -> {
                });
        try {
            for (var i = 0; i < 30; i++) {
                var frame = writer.acquire(100);
                frame.put((byte) i).position(100).flip();
                assertTrue(writer.submit(frame), "frame " + i + " was refused");
                if (i == 0) {
                    assertTrue(connection.writing.await(10, TimeUnit.SECONDS), "the writer never took the first frame");
                }
            }
            var goodbye = writer.acquire(10);
            goodbye.put((byte) 0x7F).position(10).flip();
            assertTrue(writer.submit(goodbye), "the goodbye was refused by a full queue");
            assertTrue(writer.queuedBytes() <= 1000 + 100, "queued " + writer.queuedBytes() + " bytes");
            writer.shutdownOutput();
            released.countDown();
            assertTrue(connection.outputEnded.await(10, TimeUnit.SECONDS), "the output never ended");
            var firsts = connection.firstBytes();
            assertEquals(0x7F, firsts.getLast(), "the goodbye was not the last frame written: " + firsts);
            assertEquals(0, firsts.getFirst());
            for (var i = 1; i < firsts.size() - 1; i++) {
                assertTrue(firsts.get(i) > firsts.get(i - 1), "frames written out of order: " + firsts);
            }
            assertEquals(31 - (firsts.size()), writer.dropped(), "written " + firsts);
            assertTrue(firsts.contains(29), "the newest media frame was dropped: " + firsts);
        } finally {
            writer.close();
        }
    }

    @Test
    @DisplayName("never drops a control frame to make room: the data frames around it go instead, in order")
    void controlFramesKept() throws Exception {
        var released = new CountDownLatch(1);
        var connection = new RecordingConnection(released);
        // 1000 bytes: the first frame is taken by the blocked write, nine more fill the queue
        var writer = new FrameWriter(connection, Thread.ofVirtual().factory(), MonotonicClock.system(), 1000,
                Duration.ofMinutes(1), () -> {
                });
        try {
            var tag = 0;
            for (var i = 0; i < 200; i++) {
                var control = i % 50 == 25;
                var frame = writer.acquire(control ? 40 : 100);
                frame.put((byte) (control ? 0x80 | tag++ : i % 0x80)).position(frame.limit()).flip();
                assertTrue(control ? writer.submitControl(frame) : writer.submit(frame), "frame " + i + " was refused");
                if (i == 0) {
                    assertTrue(connection.writing.await(10, TimeUnit.SECONDS), "the writer never took the first frame");
                }
            }
            // the kept control frames and the frame in flight leave room under the limit for the newest data
            assertTrue(writer.queuedBytes() <= 1000, "queued " + writer.queuedBytes() + " bytes");
            writer.shutdownOutput();
            released.countDown();
            assertTrue(connection.outputEnded.await(10, TimeUnit.SECONDS), "the output never ended");
            var firsts = connection.firstBytes();
            var controls = firsts.stream().filter(first -> (first & 0x80) != 0).toList();
            assertEquals(java.util.List.of(0x80, 0x81, 0x82, 0x83), controls, "written " + firsts);
            assertEquals(200 - firsts.size(), writer.dropped(), "written " + firsts);
            assertEquals(199 % 0x80, firsts.getLast(), "the newest frame was not written last: " + firsts);
        } finally {
            writer.close();
        }
    }

    @Test
    @DisplayName("queues a data frame past the limit when only control frames are queued, dropping none")
    void onlyControlFramesQueued() throws Exception {
        var released = new CountDownLatch(1);
        var connection = new RecordingConnection(released);
        var writer = new FrameWriter(connection, Thread.ofVirtual().factory(), MonotonicClock.system(), 300,
                Duration.ofMinutes(1), () -> {
                });
        try {
            var first = writer.acquire(100);
            first.put((byte) 1).position(100).flip();
            assertTrue(writer.submit(first));
            assertTrue(connection.writing.await(10, TimeUnit.SECONDS), "the writer never took the first frame");
            for (var i = 0; i < 3; i++) {
                var control = writer.acquire(100);
                control.put((byte) (0x80 | i)).position(100).flip();
                assertTrue(writer.submitControl(control));
            }
            var data = writer.acquire(100);
            data.put((byte) 2).position(100).flip();
            assertTrue(writer.submit(data));
            assertEquals(0, writer.dropped());
            assertEquals(500, writer.queuedBytes());
            var later = writer.acquire(100);
            later.put((byte) 3).position(100).flip();
            assertTrue(writer.submit(later));
            assertEquals(1, writer.dropped(), "the data frame queued past the limit makes room for the next");
            writer.shutdownOutput();
            released.countDown();
            assertTrue(connection.outputEnded.await(10, TimeUnit.SECONDS), "the output never ended");
            assertEquals(java.util.List.of(1, 0x80, 0x81, 0x82, 3), connection.firstBytes());
        } finally {
            writer.close();
        }
    }

    @Test
    @DisplayName("reports each accounted frame once: written when it reached the connection, discarded when dropped or closed")
    void accountsWrittenAndDiscarded() throws Exception {
        var released = new CountDownLatch(1);
        var connection = new RecordingConnection(released);
        var written = new java.util.concurrent.atomic.AtomicLong();
        var writtenBytes = new java.util.concurrent.atomic.AtomicLong();
        var discarded = new java.util.concurrent.atomic.AtomicLong();
        var discardedBytes = new java.util.concurrent.atomic.AtomicLong();
        var accounting = new FrameWriter.Accounting() {
            @Override
            public void written(int bytes) {
                written.incrementAndGet();
                writtenBytes.addAndGet(bytes);
            }

            @Override
            public void discarded(int bytes) {
                discarded.incrementAndGet();
                discardedBytes.addAndGet(bytes);
            }
        };
        var writer = new FrameWriter(connection, Thread.ofVirtual().factory(), MonotonicClock.system(), 1000,
                Duration.ofMinutes(1), () -> {
                });
        try {
            // 40 frames of 100 bytes, each accounted as the 98-byte datagram it frames; 50 more nobody accounts for
            for (var i = 0; i < 40; i++) {
                var frame = writer.acquire(100);
                frame.put((byte) i).position(100).flip();
                assertTrue(writer.submit(frame, accounting, 98));
                if (i == 0) {
                    assertTrue(connection.writing.await(10, TimeUnit.SECONDS), "the writer never took the first frame");
                }
            }
            assertEquals(0, written.get(), "a frame was reported written while the connection was stalled");
            assertEquals(writer.dropped(), discarded.get(), "the dropped frames were not reported");
            assertEquals(98 * discarded.get(), discardedBytes.get());
            for (var i = 0; i < 50; i++) {
                var frame = writer.acquire(100);
                frame.position(100).flip();
                assertTrue(writer.submit(frame));
            }
            assertEquals(40 - 1, discarded.get(), "the unaccounted frames pushed out every queued accounted one");
            var last = writer.acquire(100);
            last.put((byte) 0x7F).position(100).flip();
            assertTrue(writer.submit(last, accounting, 98));
            writer.shutdownOutput();
            released.countDown();
            assertTrue(connection.outputEnded.await(10, TimeUnit.SECONDS), "the output never ended");
            assertEquals(2, written.get(), "the frame in flight and the last one were written");
            assertEquals(2 * 98, writtenBytes.get());
            assertEquals(41, written.get() + discarded.get(), "every accounted frame was reported exactly once");
        } finally {
            writer.close();
        }
    }

    @Test
    @DisplayName("reports the accounted frames still queued as discarded when the writer closes")
    void accountsDiscardedOnClose() throws Exception {
        var released = new CountDownLatch(1);
        var connection = new BlockingConnection(released);
        var written = new java.util.concurrent.atomic.AtomicLong();
        var discarded = new java.util.concurrent.atomic.AtomicLong();
        var accounting = new FrameWriter.Accounting() {
            @Override
            public void written(int bytes) {
                written.incrementAndGet();
            }

            @Override
            public void discarded(int bytes) {
                discarded.incrementAndGet();
            }
        };
        var writer = new FrameWriter(connection, Thread.ofVirtual().factory(), MonotonicClock.system(), 1000,
                Duration.ofMinutes(1), () -> {
                });
        try {
            for (var i = 0; i < 5; i++) {
                var frame = writer.acquire(100);
                frame.position(100).flip();
                assertTrue(writer.submit(frame, accounting, 100));
            }
        } finally {
            writer.close();
            released.countDown();
        }
        var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        while (written.get() + discarded.get() < 5 && System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
        assertEquals(5, written.get() + discarded.get(), "written " + written + ", discarded " + discarded);
        assertTrue(discarded.get() >= 4, "the queued frames were not reported as discarded: " + discarded);
    }

    @Test
    @DisplayName("refuses only a frame longer than the whole queue, keeping what is queued")
    void oversizedFrameRefused() throws Exception {
        var released = new CountDownLatch(1);
        var connection = new BlockingConnection(released);
        var writer = new FrameWriter(connection, Thread.ofVirtual().factory(), MonotonicClock.system(), 1000,
                Duration.ofMinutes(1), () -> {
                });
        try {
            for (var i = 0; i < 3; i++) {
                var frame = writer.acquire(100);
                frame.position(100).flip();
                assertTrue(writer.submit(frame));
            }
            var oversized = writer.acquire(1001);
            oversized.position(1001).flip();
            assertTrue(!writer.submit(oversized), "a frame longer than the queue was queued");
            assertEquals(1, writer.dropped());
            assertEquals(300, writer.queuedBytes());
        } finally {
            released.countDown();
            writer.close();
        }
    }

    /// A connection whose writes wait for a latch, then record the first byte of each frame written.
    private static final class RecordingConnection implements StreamConnection {
        private final CountDownLatch released;
        private final CountDownLatch writing = new CountDownLatch(1);
        private final CountDownLatch outputEnded = new CountDownLatch(1);
        private final java.util.List<Integer> firsts = new java.util.ArrayList<>();

        RecordingConnection(CountDownLatch released) {
            this.released = released;
        }

        /// {@return the first byte of every frame written so far, in order}
        synchronized java.util.List<Integer> firstBytes() {
            return java.util.List.copyOf(firsts);
        }

        @Override
        public void shutdownOutput() {
            outputEnded.countDown();
        }

        @Override
        public int write(ByteBuffer source) throws IOException {
            writing.countDown();
            try {
                released.await();
            } catch (InterruptedException exception) {
                throw new IOException(exception);
            }
            synchronized (this) {
                firsts.add(source.get(source.position()) & 0xFF);
            }
            var written = source.remaining();
            source.position(source.limit());
            return written;
        }

        @Override
        public int read(ByteBuffer destination) throws IOException {
            throw new IOException("not read");
        }

        @Override
        public boolean isOpen() {
            return true;
        }

        @Override
        public void close() {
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

    /// A connection whose writes wait for a latch, then count the bytes they absorbed.
    private static final class GatedConnection implements StreamConnection {
        private final CountDownLatch released;
        private final CountDownLatch writing = new CountDownLatch(1);
        private final java.util.concurrent.atomic.AtomicInteger written = new java.util.concurrent.atomic.AtomicInteger();
        private final CountDownLatch outputEnded = new CountDownLatch(1);
        private volatile int writtenAtEnd = -1;

        GatedConnection(CountDownLatch released) {
            this.released = released;
        }

        @Override
        public void shutdownOutput() {
            writtenAtEnd = written.get();
            outputEnded.countDown();
        }

        @Override
        public int write(ByteBuffer source) throws IOException {
            writing.countDown();
            try {
                released.await();
            } catch (InterruptedException exception) {
                throw new IOException(exception);
            }
            var count = source.remaining();
            source.position(source.limit());
            written.addAndGet(count);
            return count;
        }

        @Override
        public int read(ByteBuffer destination) throws IOException {
            throw new IOException("not read");
        }

        @Override
        public boolean isOpen() {
            return true;
        }

        @Override
        public void close() {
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

    /// A connection whose writes absorb everything once the latch is released.
    private static final class BlockingConnection implements StreamConnection {
        private final CountDownLatch released;
        private volatile boolean open = true;
        private volatile boolean outputEnded;

        @Override
        public void shutdownOutput() {
            outputEnded = true;
        }

        BlockingConnection(CountDownLatch released) {
            this.released = released;
        }

        @Override
        public int write(ByteBuffer source) throws IOException {
            try {
                released.await();
            } catch (InterruptedException exception) {
                throw new IOException(exception);
            }
            var written = source.remaining();
            source.position(source.limit());
            return written;
        }

        @Override
        public int read(ByteBuffer destination) throws IOException {
            throw new IOException("not read");
        }

        @Override
        public boolean isOpen() {
            return open;
        }

        @Override
        public void close() {
            open = false;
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
}
