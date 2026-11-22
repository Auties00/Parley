package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Gathers through a stack whose resolver never answers, as a host whose DNS servers are unreachable does: the
/// lookup of a STUN server counts against the gathering timeout, and closing the agent abandons it. Also builds
/// agents with a thread factory that refuses a thread.
@DisplayName("ICE server name resolution and setup failures")
class IceResolutionTest {
    /// The system stack with a resolver that blocks until its thread is interrupted.
    static final class HangingResolverStack implements NetworkStack {
        final CountDownLatch entered = new CountDownLatch(1);
        final CountDownLatch interrupted = new CountDownLatch(1);
        private final NetworkStack system;

        HangingResolverStack(ThreadFactory threads) {
            this.system = NetworkStack.system(threads);
        }

        @Override
        public List<InetAddress> resolve(String hostName) throws IOException {
            entered.countDown();
            try {
                Thread.sleep(Duration.ofMinutes(5));
            } catch (InterruptedException exception) {
                interrupted.countDown();
                throw new InterruptedIOException("interrupted");
            }
            throw new IOException("the test resolver never answers");
        }

        @Override
        public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
            return system.bindUdp(local);
        }

        @Override
        public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
            return system.connectTcp(remote, timeout);
        }

        @Override
        public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout)
                throws IOException {
            return system.connectTls(remote, serverName, timeout);
        }

        @Override
        public StreamListener listenTcp(InetSocketAddress local) throws IOException {
            return system.listenTcp(local);
        }

        @Override
        public List<NetworkInterfaceAddress> interfaceAddresses() throws IOException {
            return system.interfaceAddresses();
        }

        @Override
        public ThreadFactory threadFactory() {
            return system.threadFactory();
        }
    }

    /// {@return the default timers with the gathering timeout set to `gather`}
    private static IceTimers gatherTimeout(Duration gather) {
        var d = IceTimers.DEFAULT;
        return new IceTimers(d.pacing(), d.checkRetransmission(), d.reliableCheckTimeout(), d.nominationDelay(),
                d.consentInterval(), d.disconnectedAfter(), d.consentExpiry(), gather, d.resolveTimeout());
    }

    /// {@return a loopback agent builder over `stack` with a STUN server whose name never resolves}
    private static IceAgent.Builder hangingStun(NetworkStack stack) {
        return IceTestPeers.loopbackBuilder()
                .networkStack(stack)
                .iceServers(List.of(IceServer.of("stun:stun.example.test:3478")));
    }

    @Test
    @DisplayName("completes gathering once the gathering timeout elapses, however long the STUN server's lookup hangs")
    void lookupBoundedByGatherTimeout() throws Exception {
        var stack = new HangingResolverStack(Thread.ofVirtual().factory());
        var completed = new CountDownLatch(1);
        try (var agent = hangingStun(stack).timers(gatherTimeout(Duration.ofMillis(300)))
                .eventListener(event -> {
                    if (event instanceof IceEvent.GatheringStateChanged(var state) && state == IceGatheringState.COMPLETE) {
                        completed.countDown();
                    }
                }).build()) {
            agent.gather();
            // The resolver never returns, so completing at all shows the 300 ms bound; a wall-clock bound tighter
            // than the latch fails only on a starved machine
            assertTrue(completed.await(5, TimeUnit.SECONDS), "gathering waited for the resolver");
            assertTrue(stack.interrupted.await(2, TimeUnit.SECONDS), "the abandoned lookup was not interrupted");
        }
    }

    @Test
    @DisplayName("close() abandons a STUN server lookup that is still running")
    void closeAbandonsLookup() throws Exception {
        var stack = new HangingResolverStack(Thread.ofVirtual().factory());
        var agent = hangingStun(stack).timers(gatherTimeout(Duration.ofMinutes(10))).build();
        agent.gather();
        assertTrue(stack.entered.await(5, TimeUnit.SECONDS), "the lookup never started");
        agent.close();
        assertTrue(stack.interrupted.await(2, TimeUnit.SECONDS), "close() left the lookup running");
    }

    @Test
    @DisplayName("an agent whose dispatcher thread is refused stops the timer thread it started")
    void dispatcherRefused() throws Exception {
        var calls = new AtomicInteger();
        var threads = new CopyOnWriteArrayList<Thread>();
        ThreadFactory factory = task -> {
            if (calls.incrementAndGet() == 2) {
                return null;
            }
            var thread = Thread.ofVirtual().unstarted(task);
            threads.add(thread);
            return thread;
        };
        var stack = new HangingResolverStack(factory);
        assertThrows(IllegalStateException.class, () -> IceTestPeers.loopbackBuilder().networkStack(stack).build());
        assertEquals(1, threads.size());
        threads.getFirst().join(Duration.ofSeconds(5));
        assertTrue(!threads.getFirst().isAlive(), "the timer thread still runs");
    }
}
