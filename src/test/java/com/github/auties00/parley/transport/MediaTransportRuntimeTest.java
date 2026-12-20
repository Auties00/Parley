package com.github.auties00.parley.transport;

import com.github.auties00.parley.net.CountingRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Covers the roles of the threads a [MediaTransport] built with a runtime starts, and the thread factory that wins
/// over the runtime.
@DisplayName("MediaTransport with a runtime")
class MediaTransportRuntimeTest {
    private static final InetSocketAddress LOOPBACK = new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 0);

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    @DisplayName("a UDP-mode transport takes its dispatcher, its timer and its socket reader from the runtime")
    void roles() throws Exception {
        var counted = new CountingRuntime();
        try (var _ = MediaTransport.builder().runtime(counted.runtime()).buildUdp(LOOPBACK)) {
            assertEquals(1, counted.count(ParleyThreadRole.DISPATCHER));
            assertEquals(1, counted.count(ParleyThreadRole.TIMER));
            assertEquals(1, counted.count(ParleyThreadRole.READER));
        }
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    @DisplayName("a thread factory set on the builder starts every thread, whatever the order of the calls")
    void factoryWins() throws Exception {
        var counted = new CountingRuntime();
        var created = new AtomicInteger();
        var delegate = Thread.ofVirtual().factory();
        ThreadFactory own = task -> {
            created.incrementAndGet();
            return delegate.newThread(task);
        };
        try (var _ = MediaTransport.builder().runtime(counted.runtime()).threadFactory(own).buildUdp(LOOPBACK)) {
            assertEquals(3, created.get());
            assertEquals(0, counted.snapshot().values().stream().mapToInt(Integer::intValue).sum());
        }
    }
}
