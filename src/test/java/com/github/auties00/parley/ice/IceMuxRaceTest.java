package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static com.github.auties00.parley.ice.IceTestPeers.loopback;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// Races between the threads of a mux and the closes of what they hand over: a connection or a share handed over while
/// the other side closes must end closed, never parked where nothing will close it. Each case repeats the race on two
/// platform threads released together, with a random spin on both sides to sweep the interleavings.
@DisplayName("ICE muxes racing their closes")
@Timeout(120)
class IceMuxRaceTest {
    private static final NetworkStack STACK = NetworkStack.system(Thread.ofVirtual().name("mux-race-", 0).factory());

    /// Runs `left` on this thread and `right` on another, together, `rounds` times, `setup` before each round.
    private static void race(int rounds, Runnable setup, Runnable left, Runnable right) throws Exception {
        var barrier = new CyclicBarrier(2);
        var failure = new AtomicReference<Throwable>();
        var other = Thread.ofPlatform().start(() -> {
            try {
                for (var round = 0; round < rounds; round++) {
                    barrier.await();
                    spin();
                    right.run();
                    barrier.await();
                }
            } catch (Throwable throwable) {
                failure.compareAndSet(null, throwable);
                barrier.reset();
            }
        });
        try {
            for (var round = 0; round < rounds && failure.get() == null; round++) {
                setup.run();
                barrier.await();
                spin();
                left.run();
                barrier.await();
            }
        } catch (Throwable throwable) {
            // the other thread would wait at the barrier forever and the join would hide this failure behind the
            // test's timeout: an interrupt ends its wait, now or at its next one
            other.interrupt();
            throw throwable;
        } finally {
            other.join();
        }
        if (failure.get() != null) {
            throw new AssertionError(failure.get());
        }
    }

    /// {@return a UDP mux on an ephemeral loopback port, retried for up to 10 s while Windows reports no buffer space}
    ///
    /// A full suite opens and closes thousands of sockets, other processes on the host too, and Windows then refuses a
    /// bind for a while with `WSAENOBUFS`: the race is about the close, not about the bind.
    private static IceUdpMux openUdp() {
        var deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(10);
        while (true) {
            try {
                return IceUdpMux.open(STACK, new InetSocketAddress(loopback(), 0));
            } catch (java.net.SocketException exception) {
                if (!String.valueOf(exception.getMessage()).contains("No buffer space")
                        || System.nanoTime() > deadline) {
                    throw new AssertionError(exception);
                }
                try {
                    Thread.sleep(50);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    throw new AssertionError(interrupted);
                }
            } catch (IOException exception) {
                throw new AssertionError(exception);
            }
        }
    }

    private static void spin() {
        var count = ThreadLocalRandom.current().nextInt(200);
        for (var index = 0; index < count; index++) {
            Thread.onSpinWait();
        }
    }

    @Test
    @DisplayName("a connection the TCP mux hands to a share while it closes is closed, not parked behind the close")
    void tcpOfferWhileClosing() throws Exception {
        try (var mux = IceTcpMux.open(STACK, new InetSocketAddress(loopback(), 0))) {
            var share = new AtomicReference<IceTcpMux.Share>();
            var connection = new AtomicReference<FakeConnection>();
            var counter = new int[1];
            var leaked = new int[1];
            race(20_000, () -> {
                        if (connection.get() != null && connection.get().isOpen()) {
                            leaked[0]++;
                        }
                        try {
                            share.set(mux.share(loopback(), "frag" + counter[0]++));
                        } catch (IOException exception) {
                            throw new AssertionError(exception);
                        }
                        connection.set(new FakeConnection());
                    },
                    () -> share.get().offer(connection.get()),
                    () -> share.get().close());
            if (connection.get().isOpen()) {
                leaked[0]++;
            }
            assertEquals(0, leaked[0], "connections left open behind a closed share");
        }
    }

    @Test
    @DisplayName("a UDP share made while its mux closes ends closed")
    void udpShareWhileClosing() throws Exception {
        var mux = new AtomicReference<IceUdpMux>();
        var made = new AtomicReference<IceMuxShare>();
        var open = new int[1];
        race(3_000, () -> {
                    countOpen(made.getAndSet(null), open);
                    mux.set(openUdp());
                },
                () -> {
                    try {
                        made.set(mux.get().share(loopback(), "frag"));
                    } catch (IOException ignored) {
                        // the mux closed first
                    }
                },
                () -> mux.get().close());
        countOpen(made.get(), open);
        assertEquals(0, open[0], "shares left open on a closed UDP mux");
    }

    @Test
    @DisplayName("a TCP share made while its mux closes ends closed")
    void tcpShareWhileClosing() throws Exception {
        var mux = new AtomicReference<IceTcpMux>();
        var made = new AtomicReference<IceMuxShare>();
        var open = new int[1];
        race(3_000, () -> {
                    countOpen(made.getAndSet(null), open);
                    try {
                        mux.set(IceTcpMux.open(STACK, new InetSocketAddress(loopback(), 0)));
                    } catch (IOException exception) {
                        throw new AssertionError(exception);
                    }
                },
                () -> {
                    try {
                        made.set(mux.get().share(loopback(), "frag"));
                    } catch (IOException ignored) {
                        // the mux closed first
                    }
                },
                () -> mux.get().close());
        countOpen(made.get(), open);
        assertEquals(0, open[0], "shares left open on a closed TCP mux");
    }

    /// Counts `share` in `open` when it is still open after its mux closed.
    private static void countOpen(IceMuxShare share, int[] open) {
        if (share != null && share.isOpen()) {
            open[0]++;
        }
    }

    /// A connection that only records whether it was closed.
    private static final class FakeConnection implements StreamConnection {
        private final AtomicBoolean open = new AtomicBoolean(true);

        @Override
        public InetSocketAddress localAddress() {
            return new InetSocketAddress(loopback(), 1);
        }

        @Override
        public InetSocketAddress remoteAddress() {
            return new InetSocketAddress(loopback(), 2);
        }

        @Override
        public int read(ByteBuffer destination) {
            return -1;
        }

        @Override
        public int write(ByteBuffer source) {
            var count = source.remaining();
            source.position(source.limit());
            return count;
        }

        @Override
        public boolean isOpen() {
            return open.get();
        }

        @Override
        public void close() {
            open.set(false);
        }
    }
}
