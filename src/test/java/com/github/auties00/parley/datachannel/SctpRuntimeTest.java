package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.net.CountingRuntime;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers [SctpConfig#withRuntime(ParleyRuntime)], the clock an SCTP association times its retransmissions on, and the
/// roles an SCTP transport starts its threads in.
@DisplayName("SCTP with a runtime")
class SctpRuntimeTest {
    @Test
    @DisplayName("takes the runtime's timer factory in place of the default only")
    void configuration() {
        var runtime = ParleyRuntime.builder().build();
        assertSame(runtime.asSingleFactory(ParleyThreadRole.TIMER), SctpConfig.defaults().withRuntime(runtime).threadFactory());
        ThreadFactory factory = Thread.ofVirtual().factory();
        assertSame(factory, SctpConfig.defaults().withThreadFactory(factory).withRuntime(runtime).threadFactory());
        assertSame(factory, SctpConfig.defaults().withRuntime(runtime).withThreadFactory(factory).threadFactory());
    }

    @Test
    @DisplayName("takes the runtime's clock in place of the system clock only")
    void clock() {
        MonotonicClock runtimeClock = () -> 7;
        var runtime = ParleyRuntime.builder().clock(runtimeClock).build();
        assertSame(MonotonicClock.system(), SctpConfig.defaults().clock());
        assertSame(runtimeClock, SctpConfig.defaults().withRuntime(runtime).clock());
        MonotonicClock own = () -> 9;
        assertSame(own, SctpConfig.defaults().withClock(own).withRuntime(runtime).clock());
        assertSame(own, SctpConfig.defaults().withRuntime(runtime).withClock(own).clock());
        var factory = Thread.ofVirtual().factory();
        var both = SctpConfig.defaults().withThreadFactory(factory).withRuntime(runtime);
        assertSame(factory, both.threadFactory());
        assertSame(runtimeClock, both.clock(), "a thread factory of its own does not keep the system clock");
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    @DisplayName("times the association's retransmissions on the configured clock")
    void timers() throws Exception {
        // A clock that stands still: the client's INIT is never retransmitted while it does not move, and once it
        // jumps past the retransmission timeout the next wake-up of the timer thread retransmits it
        var clock = new AtomicLong(1_000_000_000L);
        var pipe = LoopbackDatagramTransport.pair();
        var sent = new AtomicInteger();
        pipe[1].setReceiver((_, _) -> sent.incrementAndGet());
        try (var client = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults().withClock(clock::get))) {
            var start = Thread.ofVirtual().start(() -> {
                try {
                    client.start(DtlsRole.CLIENT, 5000, Duration.ofSeconds(15));
                } catch (Exception _) {
                    // The association never completes: the server end only counts
                }
            });
            var deadline = System.nanoTime() + 5_000_000_000L;
            while (sent.get() == 0 && System.nanoTime() < deadline) {
                Thread.sleep(5);
            }
            assertEquals(1, sent.get(), "the first INIT");
            Thread.sleep(1_500);
            assertEquals(1, sent.get(), "no retransmission while the clock stands still");
            clock.addAndGet(5_000_000_000L);
            deadline = System.nanoTime() + 5_000_000_000L;
            while (sent.get() < 2 && System.nanoTime() < deadline) {
                Thread.sleep(5);
            }
            assertTrue(sent.get() >= 2, "a retransmission once the clock passed the timeout");
            client.close();
            start.join();
        }
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    @DisplayName("starts the listeners of a transport configured with a runtime on the runtime's listener role")
    void listeners() {
        var counted = new CountingRuntime();
        var pipe = LoopbackDatagramTransport.pair();
        try (var transport = SctpTransport.overDatagrams(pipe[0],
                SctpConfig.defaults().withRuntime(counted.runtime()));
             var _ = transport.addListener(_ -> {
             });
             var _ = transport.addListener(_ -> {
             })) {
            assertEquals(2, counted.count(ParleyThreadRole.LISTENER));
            assertEquals(0, counted.count(ParleyThreadRole.TIMER));
        }
    }
}
