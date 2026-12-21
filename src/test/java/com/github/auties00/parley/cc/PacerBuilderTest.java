package com.github.auties00.parley.cc;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.PacketSink;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.lang.management.ManagementFactory;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the public pacer a custom controller builds and drives: its builder, the rates set together, the hold of
/// a full congestion window, probes and the cluster [Pacer#currentProbe()] names, on the pacer's own thread and the
/// system clock.
@Timeout(30)
@DisplayName("Pacer builder and control")
class PacerBuilderTest {
    private static final long SECOND = 1_000_000_000L;

    private static ThreadFactory counting(AtomicInteger count) {
        return runnable -> {
            count.incrementAndGet();
            return Thread.ofVirtual().unstarted(runnable);
        };
    }

    @Test
    @DisplayName("starts one thread from the factory given, at the rate given, and sets pacing and padding together")
    void build() {
        var threads = new AtomicInteger();
        var pacer = Pacer.builder(MonotonicClock.system(), counting(threads)).pacingRate(1_234_000).build();
        try {
            assertEquals(1, threads.get());
            assertEquals(1_234_000, pacer.pacingRate());
            pacer.setRates(2_000_000, 100_000);
            assertEquals(2_000_000, pacer.pacingRate());
            assertThrows(IllegalArgumentException.class, () -> pacer.setRates(0, 0));
            assertThrows(IllegalArgumentException.class, () -> pacer.setRates(1, -1));
        } finally {
            pacer.close();
        }
        assertTrue(pacer.isClosed());
    }

    @Test
    @DisplayName("takes its clock and its thread from the PACER role of a runtime")
    void runtime() {
        var threads = new AtomicInteger();
        var runtime = ParleyRuntime.builder().threads(ParleyThreadRole.PACER, counting(threads)).build();
        var pacer = Pacer.builder(runtime).build();
        try {
            assertEquals(1, threads.get());
            assertEquals((long) (CongestionConfig.DEFAULT_START_BITRATE_BPS * CongestionConfig.DEFAULT_PACING_FACTOR),
                    pacer.pacingRate());
        } finally {
            pacer.close();
        }
    }

    @Test
    @DisplayName("refuses settings out of range")
    void validation() {
        var builder = Pacer.builder(MonotonicClock.system(), Thread.ofVirtual().factory());
        assertThrows(IllegalArgumentException.class, () -> builder.pacingRate(0));
        assertThrows(IllegalArgumentException.class, () -> builder.paddingRate(-1));
        assertThrows(IllegalArgumentException.class, () -> builder.maxQueueTime(Duration.ZERO));
        assertThrows(NullPointerException.class, () -> builder.failureListener(null));
    }

    @Test
    @DisplayName("holds video while congested and sends audio inline meanwhile, then releases the video")
    void congested() throws Exception {
        var pacer = Pacer.builder(MonotonicClock.system(), Thread.ofVirtual().factory()).pacingRate(10_000_000)
                .build();
        try {
            var sent = new LinkedBlockingQueue<Priority>();
            pacer.setCongested(true, System.nanoTime() + 30 * SECOND);
            assertTrue(pacer.isCongested());
            // Media first, so the keep-alive of a held pacer has already sent something
            pacer.schedule(ByteBuffer.allocate(100), Priority.AUDIO, 1, _ -> sent.add(Priority.AUDIO));
            assertEquals(Priority.AUDIO, sent.poll(5, TimeUnit.SECONDS));
            pacer.schedule(ByteBuffer.allocate(1_000), Priority.VIDEO, 2, _ -> sent.add(Priority.VIDEO));
            pacer.schedule(ByteBuffer.allocate(100), Priority.AUDIO, 1, _ -> sent.add(Priority.AUDIO));
            assertEquals(Priority.AUDIO, sent.poll(5, TimeUnit.SECONDS), "audio passes the full window");
            assertNull(sent.poll(150, TimeUnit.MILLISECONDS), "video waits while the window is full");
            pacer.setCongested(false, 0);
            assertFalse(pacer.isCongested());
            assertEquals(Priority.VIDEO, sent.poll(5, TimeUnit.SECONDS), "video leaves once the window opens");
        } finally {
            pacer.close();
        }
    }

    @Test
    @DisplayName("sends a probe's packets with the cluster bound for the sink, and nothing bound outside it")
    void probe() throws Exception {
        var pacer = Pacer.builder(MonotonicClock.system(), Thread.ofPlatform().daemon().factory())
                .pacingRate(500_000).build();
        try {
            assertNull(Pacer.currentProbe());
            var cluster = ProbeCluster.of(7, 4_000_000, System.nanoTime());
            var seen = new CopyOnWriteArrayList<Optional<ProbeCluster>>();
            var allocated = new CopyOnWriteArrayList<Long>();
            var threads = (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();
            var done = new CountDownLatch(cluster.minPackets());
            PacketSink sink = _ -> {
                // A controller reads the cluster for every packet: the reads allocate nothing, in a probe or not.
                // The first read of a thread fills its scoped value cache, so the reads measured come after it
                ProbeCluster probe = Pacer.currentProbe();
                var before = threads.getCurrentThreadAllocatedBytes();
                for (var read = 0; read < 1_000; read++) {
                    probe = Pacer.currentProbe();
                }
                // a platform thread, which counts its allocation
                allocated.add(before < 0 ? Long.MAX_VALUE : threads.getCurrentThreadAllocatedBytes() - before);
                seen.add(Optional.ofNullable(probe));
                done.countDown();
            };
            for (var index = 0; index < cluster.minPackets(); index++) {
                pacer.schedule(ByteBuffer.allocate(1_200), Priority.VIDEO, 3, sink);
            }
            pacer.addProbe(cluster);
            assertTrue(done.await(5, TimeUnit.SECONDS));
            assertTrue(seen.stream().anyMatch(probe -> probe.isPresent() && probe.get() == cluster),
                    "the probe's packets saw their cluster: " + seen);
            assertTrue(allocated.stream().allMatch(bytes -> bytes < 1_000), "reads allocated: " + allocated);
            assertNull(Pacer.currentProbe(), "nothing is bound on another thread");
        } finally {
            pacer.close();
        }
    }

    @Test
    @DisplayName("reports a failure to the listener given to the builder")
    void failureListener() throws Exception {
        var failures = new LinkedBlockingQueue<Throwable>();
        // A clock that fails on the pacer's thread only
        MonotonicClock failing = () -> {
            if (Thread.currentThread().getName().startsWith("failing-pacer")) {
                throw new IllegalStateException("clock failure");
            }
            return System.nanoTime();
        };
        var pacer = Pacer.builder(failing, Thread.ofVirtual().name("failing-pacer").factory())
                .failureListener(failures::add).build();
        try {
            var cause = failures.poll(10, TimeUnit.SECONDS);
            assertTrue(cause instanceof IllegalStateException, "failure: " + cause);
            assertTrue(pacer.isClosed());
            assertTrue(pacer.failures() >= Pacer.MAX_CONSECUTIVE_FAILURES);
        } finally {
            pacer.close();
        }
    }
}
