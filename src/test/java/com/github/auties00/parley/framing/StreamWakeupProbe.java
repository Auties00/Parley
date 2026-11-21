package com.github.auties00.parley.framing;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/// Runs JDK-stack TCP connections the way an ICE-TCP or TURN TCP link does, a reader thread and a [FrameWriter] on
/// each end, all from a virtual-thread factory, both ends writing while the client ends its output after 50 ms, and
/// prints how many runs never read the client's end of the stream: `lost <n> of <runs>`. Run in a JVM of its own by
/// [StreamWakeupTest].
final class StreamWakeupProbe {
    private StreamWakeupProbe() {
    }

    public static void main(String[] args) throws Exception {
        var runs = Integer.parseInt(args[0]);
        var threads = Thread.ofVirtual().name("wakeup-", 0).factory();
        var stack = NetworkStack.system(threads);
        var loopback = new InetSocketAddress(InetAddress.getLoopbackAddress(), 0);
        var lost = 0;
        for (var run = 0; run < runs; run++) {
            try (var listener = stack.listenTcp(loopback);
                 var client = stack.connectTcp(listener.localAddress(), Duration.ofSeconds(5));
                 var accepted = listener.accept();
                 var clientWriter = new FrameWriter(client, threads, MonotonicClock.system(),
                         FrameWriter.DEFAULT_MAX_QUEUED_BYTES, Duration.ofSeconds(30), () -> { });
                 var acceptedWriter = new FrameWriter(accepted, threads, MonotonicClock.system(),
                         FrameWriter.DEFAULT_MAX_QUEUED_BYTES, Duration.ofSeconds(30), () -> { })) {
                var stop = new AtomicBoolean();
                var endOfStream = new CountDownLatch(1);
                threads.newThread(() -> drain(accepted, endOfStream)).start();
                threads.newThread(() -> drain(client, new CountDownLatch(1))).start();
                threads.newThread(() -> {
                    while (!stop.get() && submit(acceptedWriter)) {
                        Thread.onSpinWait();
                    }
                }).start();
                var end = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(50);
                while (System.nanoTime() < end && submit(clientWriter)) {
                    Thread.onSpinWait();
                }
                clientWriter.shutdownOutput();
                if (!endOfStream.await(3, TimeUnit.SECONDS)) {
                    lost++;
                    System.out.println("run " + run + ": the end of the stream was not read");
                }
                stop.set(true);
            }
        }
        System.out.println("lost " + lost + " of " + runs);
        System.exit(0);
    }

    /// Reads `connection` until its end, counting `endOfStream` down there.
    private static void drain(StreamConnection connection, CountDownLatch endOfStream) {
        var buffer = java.nio.ByteBuffer.allocate(131_074);
        try {
            while (connection.read(buffer.clear()) >= 0) {
                // discard
            }
            endOfStream.countDown();
        } catch (IOException _) {
            // closed at the end of the run
        }
    }

    /// Queues one 1102-byte frame, as large as a data-channel message of the ICE-TCP close tests.
    ///
    /// @return whether the writer still takes frames
    private static boolean submit(FrameWriter writer) {
        try {
            writer.submit(writer.acquire(1102));
            return true;
        } catch (IOException _) {
            return false;
        }
    }
}
