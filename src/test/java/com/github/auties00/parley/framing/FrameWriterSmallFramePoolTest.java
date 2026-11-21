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
import static org.junit.jupiter.api.Assertions.assertTrue;

/// [FrameWriter]'s class doc promises that the writer keeps enough buffers to refill a full queue of media-sized
/// frames, so once a flow has reached its deepest queue it allocates no more buffers. An audio flow is made of media
/// frames too: a 160-byte Opus frame is the packet the README's per-packet figures use.
@DisplayName("FrameWriter buffer pool with audio-sized frames")
class FrameWriterSmallFramePoolTest {
    @Test
    @DisplayName("reuses every buffer of a drained deep queue of 160-byte audio frames")
    void drainedQueueOfAudioFramesReused() throws Exception {
        var released = new CountDownLatch(1);
        var connection = new BlockingConnection(released);
        var writer = new FrameWriter(connection, Thread.ofVirtual().factory(), MonotonicClock.system(),
                FrameWriter.DEFAULT_MAX_QUEUED_BYTES, Duration.ofMinutes(1), () -> {
                });
        try {
            // 3000 frames of 160 bytes stay below the default 512 KiB queue, so none is dropped
            var frames = 3000;
            Set<ByteBuffer> submitted = Collections.newSetFromMap(new IdentityHashMap<>());
            for (var i = 0; i < frames; i++) {
                var frame = writer.acquire(160);
                frame.position(160).flip();
                submitted.add(frame);
                assertTrue(writer.submit(frame), "frame " + i + " was dropped");
            }
            assertEquals(frames, submitted.size());
            assertEquals(0, writer.dropped());
            released.countDown();
            var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
            while (writer.queuedBytes() > 0) {
                assertTrue(System.nanoTime() < deadline, "the writer did not drain");
                Thread.sleep(1);
            }
            var reused = 0;
            for (var i = 0; i < frames; i++) {
                if (submitted.contains(writer.acquire(160))) {
                    reused++;
                }
            }
            assertEquals(frames, reused, "buffers of 2048 bytes allocated anew to refill the same queue after it drained");
        } finally {
            writer.close();
        }
    }

    /// A connection whose writes absorb everything once the latch is released.
    private static final class BlockingConnection implements StreamConnection {
        private final CountDownLatch released;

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
}
