package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.CountingRuntime;
import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.ParleyThreadRole;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers what an [IceAgent] and an [IceUdpMux] take from a runtime: the roles of their threads and the network
/// stack, with the stack set on the builder winning over the runtime's.
@DisplayName("ICE with a runtime")
class IceAgentRuntimeTest {
    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    @DisplayName("an agent starts its scheduler on the timer role and its dispatcher on the dispatcher role")
    void roles() {
        var counted = new CountingRuntime();
        try (var _ = IceAgent.builder().runtime(counted.runtime()).build()) {
            assertEquals(1, counted.count(ParleyThreadRole.TIMER));
            assertEquals(1, counted.count(ParleyThreadRole.DISPATCHER));
            assertEquals(0, counted.count(ParleyThreadRole.READER));
        }
    }

    @Test
    @Timeout(value = 30, unit = TimeUnit.SECONDS)
    @DisplayName("an agent gathers through the runtime's stack, reading it on the stack's own factory")
    void runtimeStack() throws Exception {
        var counted = new CountingRuntime();
        var stack = new LoopbackStack(counted.runtime().threads(ParleyThreadRole.READER));
        var runtime = counted.runtime().toBuilder().networkStack(stack).build();
        var complete = new CountDownLatch(1);
        try (var agent = IceAgent.builder().runtime(runtime).tcpCandidates(false).loopbackCandidates(true)
                .eventListener(event -> {
                    if (event instanceof IceEvent.GatheringStateChanged(var state) && state == IceGatheringState.COMPLETE) {
                        complete.countDown();
                    }
                })
                .build()) {
            agent.gather();
            assertTrue(complete.await(20, TimeUnit.SECONDS), "gathering did not complete");
            assertTrue(stack.listed.get() > 0, "the runtime's stack was not used");
            assertEquals(1, counted.count(ParleyThreadRole.READER));
        }
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    @DisplayName("a stack set on the builder wins over the runtime's")
    void builderStackWins() throws Exception {
        var counted = new CountingRuntime();
        var runtimeStack = new LoopbackStack(Thread.ofVirtual().factory());
        var builderStack = new LoopbackStack(Thread.ofVirtual().factory());
        var runtime = counted.runtime().toBuilder().networkStack(runtimeStack).build();
        var complete = new CountDownLatch(1);
        try (var agent = IceAgent.builder().networkStack(builderStack).runtime(runtime).tcpCandidates(false)
                .loopbackCandidates(true)
                .eventListener(event -> {
                    if (event instanceof IceEvent.GatheringStateChanged(var state) && state == IceGatheringState.COMPLETE) {
                        complete.countDown();
                    }
                })
                .build()) {
            agent.gather();
            assertTrue(complete.await(15, TimeUnit.SECONDS), "gathering did not complete");
            assertEquals(0, runtimeStack.listed.get());
            assertTrue(builderStack.listed.get() > 0);
        }
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    @DisplayName("a mux opened with a runtime reads a system stack on the runtime's reader role")
    void muxReader() throws Exception {
        var counted = new CountingRuntime();
        var stack = NetworkStack.system(Thread.ofVirtual().factory());
        try (var _ = IceUdpMux.open(stack, new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 0),
                counted.runtime())) {
            assertEquals(1, counted.count(ParleyThreadRole.READER));
        }
    }

    /// A stack of the application's own over the system stack that lists the IPv4 loopback interface only and counts
    /// how often it was asked.
    private static final class LoopbackStack implements NetworkStack {
        private final NetworkStack delegate = NetworkStack.system(Thread.ofVirtual().factory());
        private final ThreadFactory threadFactory;
        private final AtomicInteger listed = new AtomicInteger();

        private LoopbackStack(ThreadFactory threadFactory) {
            this.threadFactory = threadFactory;
        }

        @Override
        public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
            return delegate.bindUdp(local);
        }

        @Override
        public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
            return delegate.connectTcp(remote, timeout);
        }

        @Override
        public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout)
                throws IOException {
            return delegate.connectTls(remote, serverName, timeout);
        }

        @Override
        public StreamListener listenTcp(InetSocketAddress local) throws IOException {
            return delegate.listenTcp(local);
        }

        @Override
        public List<NetworkInterfaceAddress> interfaceAddresses() {
            listed.incrementAndGet();
            return List.of(new NetworkInterfaceAddress("lo", InetAddress.ofLiteral("127.0.0.1"), 8, true, false,
                    false));
        }

        @Override
        public ThreadFactory threadFactory() {
            return threadFactory;
        }
    }
}
