package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.StreamConnection;
import org.openjdk.jmh.annotations.*;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.TimeUnit;

/// Queues RFC 4571 frames on an ICE-TCP link whose connection absorbs every write: each frame is copied once into a
/// recycled buffer and handed to the writer thread, so a flow allocates nothing once its buffers exist.
///
/// Each invocation holds the connection's writes, queues a burst of [#BURST] frames, deeper than a short pool would
/// cover, releases the writes and waits until the writer wrote them all. The queue therefore reaches the same depth in
/// every burst and never fills, so no frame is refused and the allocation per frame does not depend on how the
/// benchmark thread and the writer thread interleave, which a free-running sender racing the writer would make it.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class TcpLinkBenchmark {
    /// The frames of one invocation: 256 frames of 1202 bytes fill well over half of the writer's queue.
    private static final int BURST = 256;

    private IcePath.TcpLink link;
    private Sink sink;
    private long expected;
    private ByteBuffer datagram;

    @Setup
    public void setup() {
        sink = new Sink();
        link = new IcePath.TcpLink(sink, Thread.ofVirtual().factory(), MonotonicClock.system(), Duration.ofSeconds(30));
        datagram = ByteBuffer.allocate(1200);
    }

    @TearDown
    public void tearDown() {
        link.close();
    }

    /// Queues a burst of 1200-byte datagrams and waits until the writer wrote them; the score is per datagram.
    @Benchmark
    @OperationsPerInvocation(BURST)
    public long send() throws IOException {
        sink.held = true;
        for (var i = 0; i < BURST; i++) {
            link.send(datagram.clear());
        }
        sink.held = false;
        expected += BURST;
        while (sink.frames < expected) {
            Thread.onSpinWait();
        }
        return expected;
    }

    /// A connection that absorbs every write and counts the frames written; a write spins while the writes are held.
    private static final class Sink implements StreamConnection {
        private volatile boolean open = true;

        /// Whether writes wait; a spin, not a park, so holding them allocates nothing.
        private volatile boolean held;

        /// The frames written so far; only the writer thread writes it.
        private volatile long frames;

        @Override
        public int write(ByteBuffer source) {
            while (held) {
                Thread.onSpinWait();
            }
            var written = source.remaining();
            source.position(source.limit());
            frames++;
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
