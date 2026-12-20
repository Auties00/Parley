package com.github.auties00.parley.mdns;

import com.github.auties00.parley.net.MonotonicClock;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the clock a resolver measures the lifetime of its cached answers on.
@DisplayName("multicast DNS on an injected clock")
class MdnsClockTest {
    private static final ThreadFactory THREADS = Thread.ofVirtual().name("mdns-clock-", 0).factory();

    @Test
    @Timeout(value = 30, unit = TimeUnit.SECONDS)
    @DisplayName("a cached answer expires when the resolver's clock passes its lifetime")
    void cacheExpiresOnClock() throws Exception {
        // real time plus an offset the test moves forward, so lookup timeouts still elapse
        var offset = new AtomicLong();
        MonotonicClock clock = () -> System.nanoTime() + offset.get();
        var hub = new MemoryMdnsLink();
        var responder = new MdnsResponder(hub.channel("10.0.0.2", 5353), THREADS);
        try (var resolver = new MdnsResolver(List.of(hub.channel("10.0.0.3", 50000)), List.of(), THREADS,
                OnLink.PRIVATE_SCOPE, clock)) {
            var name = responder.register(InetAddress.ofLiteral("192.168.0.7"));
            assertTrue(resolver.resolve(name, Duration.ofSeconds(5)).isPresent(), "the name was not resolved");
            responder.close();
            assertTrue(resolver.resolve(name, Duration.ofMillis(500)).isPresent(), "the answer was not cached");
            offset.addAndGet(TimeUnit.DAYS.toNanos(1));
            assertTrue(resolver.resolve(name, Duration.ofMillis(500)).isEmpty(), "the answer outlived its lifetime");
        } finally {
            responder.close();
        }
    }
}
