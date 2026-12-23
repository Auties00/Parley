package com.github.auties00.parley.dtls;

import com.github.auties00.parley.net.CustomScheduler;
import com.github.auties00.parley.net.MemoryDatagramPath;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.Scheduler;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A DTLS transport whose configuration carries a scheduler runs its retransmission timer and its handshake timeout
/// on it: under a deterministic scheduler a lost flight is sent again exactly when the clock reaches the timeout,
/// and never because real time passed, while the handshake timeout runs out on real time as well.
@DisplayName("DtlsTransport on a scheduler")
@Timeout(60)
class DtlsSharedSchedulerTest {
    private static void await(BooleanSupplier condition) throws InterruptedException {
        var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("timed out");
            }
            Thread.sleep(2);
        }
    }

    @Test
    @DisplayName("retransmits a lost first flight at the deterministic timeout and then connects")
    void retransmitsOnTheScheduler() throws Exception {
        var scheduler = Scheduler.deterministic();
        var runtime = ParleyRuntime.builder().scheduler(scheduler).build();
        var link = MemoryDatagramPath.pair("dtls");
        var lost = new AtomicInteger();
        link[0].setDrop(_ -> lost.getAndIncrement() == 0);
        var clientCertificate = DtlsCertificate.generateEcdsa();
        var serverCertificate = DtlsCertificate.generateEcdsa();
        var client = DtlsTransport.over(link[0], DtlsConfig.of(clientCertificate)
                .withVersions(java.util.Set.of(DtlsVersion.DTLS_1_2)).withRuntime(runtime));
        var server = DtlsTransport.over(link[1], DtlsConfig.of(serverCertificate)
                .withVersions(java.util.Set.of(DtlsVersion.DTLS_1_2)).withRuntime(runtime));
        var failure = new AtomicReference<Throwable>();
        var clientThread = Thread.ofPlatform().start(() -> {
            try {
                client.handshake(DtlsRole.CLIENT, serverCertificate.fingerprints(), Duration.ofSeconds(30));
            } catch (Throwable exception) {
                failure.compareAndSet(null, exception);
            }
        });
        var serverThread = Thread.ofPlatform().start(() -> {
            try {
                server.handshake(DtlsRole.SERVER, clientCertificate.fingerprints(), Duration.ofSeconds(30));
            } catch (Throwable exception) {
                failure.compareAndSet(null, exception);
            }
        });
        try {
            await(() -> link[0].sent() == 1);
            // the first ClientHello was lost: nothing moves while the deterministic clock stands still
            Thread.sleep(600);
            scheduler.runDue();
            assertEquals(1, link[0].sent());
            scheduler.advance(DtlsConfig.DEFAULT_INITIAL_RETRANSMIT.minusMillis(1));
            Thread.sleep(50);
            assertEquals(1, link[0].sent());
            scheduler.advance(Duration.ofMillis(1));
            await(() -> link[0].sent() >= 2);
            for (var step = 0; step < 200 && (clientThread.isAlive() || serverThread.isAlive()); step++) {
                scheduler.advance(Duration.ofMillis(100));
                Thread.sleep(5);
            }
            clientThread.join(Duration.ofSeconds(10));
            serverThread.join(Duration.ofSeconds(10));
            if (failure.get() != null) {
                throw new AssertionError(failure.get());
            }
            assertEquals(DtlsState.CONNECTED, client.state());
            assertEquals(DtlsState.CONNECTED, server.state());
        } finally {
            client.close();
            server.close();
        }
        assertEquals(0, scheduler.pendingTasks(), "closed transports left tasks on the shared scheduler");
    }

    @Test
    @DisplayName("times the handshake out on the deterministic clock, not on real time")
    void timesOutOnTheScheduler() throws Exception {
        var scheduler = Scheduler.deterministic();
        var link = MemoryDatagramPath.pair("silent");
        link[0].setDrop(_ -> true);
        var certificate = DtlsCertificate.generateEcdsa();
        var client = DtlsTransport.over(link[0], DtlsConfig.of(certificate)
                .withClock(scheduler.clock()).withScheduler(scheduler));
        var failure = new AtomicReference<Throwable>();
        var thread = Thread.ofPlatform().start(() -> {
            try {
                client.handshake(DtlsRole.CLIENT, List.of(DtlsCertificate.generateEcdsa().fingerprints().getFirst()),
                        Duration.ofSeconds(10));
            } catch (Throwable exception) {
                failure.set(exception);
            }
        });
        try {
            await(() -> link[0].sent() == 1);
            Thread.sleep(300);
            scheduler.advance(Duration.ofSeconds(9));
            Thread.sleep(100);
            assertTrue(thread.isAlive(), "the handshake ended before its deterministic timeout");
            for (var step = 0; step < 50 && thread.isAlive(); step++) {
                scheduler.advance(Duration.ofMillis(100));
                Thread.sleep(5);
            }
            thread.join(Duration.ofSeconds(10));
            assertInstanceOf(DtlsException.class, failure.get());
            assertTrue(link[0].sent() > 2, "no retransmission ran on the scheduler");
        } finally {
            client.close();
        }
    }

    @Test
    @DisplayName("times a handshake out when its scheduler was closed, which runs none of its timers")
    void closedScheduler() throws Exception {
        var scheduler = Scheduler.ofThread(Thread.ofVirtual().factory());
        scheduler.close();
        var runtime = ParleyRuntime.builder().scheduler(scheduler).build();
        var link = MemoryDatagramPath.pair("unscheduled");
        link[0].setDrop(_ -> true);
        var client = DtlsTransport.over(link[0], DtlsConfig.of(DtlsCertificate.generateEcdsa()).withRuntime(runtime));
        var failure = new AtomicReference<Throwable>();
        var thread = Thread.ofPlatform().start(() -> {
            try {
                client.handshake(DtlsRole.CLIENT, List.of(DtlsCertificate.generateEcdsa().fingerprints().getFirst()),
                        Duration.ofMillis(500));
            } catch (Throwable exception) {
                failure.set(exception);
            }
        });
        try {
            thread.join(Duration.ofSeconds(10));
            assertTrue(!thread.isAlive(), "the handshake waited past its timeout for a timer that never runs");
            assertInstanceOf(DtlsException.class, failure.get());
        } finally {
            client.close();
            thread.join(Duration.ofSeconds(5));
        }
    }

    @Test
    @DisplayName("retransmits at once when the clock passes the flight's deadline while the handshake schedules its "
            + "wake-up")
    void advanceBetweenClockReadAndSchedule() throws Exception {
        var inner = Scheduler.deterministic();
        var advanceBy = new AtomicLong();
        CustomScheduler advancing = new CustomScheduler() {
            @Override
            public MonotonicClock clock() {
                return inner.clock();
            }

            @Override
            public Scheduled schedule(long delayNanos, Runnable task) {
                advance();
                return inner.schedule(delayNanos, task);
            }

            @Override
            public Scheduled scheduleAt(long dueNanos, Runnable task) {
                advance();
                return inner.scheduleAt(dueNanos, task);
            }

            // stands for a test thread advancing the clock after the handshake read it and before the task is queued
            private void advance() {
                var nanos = advanceBy.getAndSet(0);
                if (nanos > 0) {
                    inner.advance(Duration.ofNanos(nanos));
                }
            }
        };
        advanceBy.set(DtlsConfig.DEFAULT_INITIAL_RETRANSMIT.toNanos());
        var runtime = ParleyRuntime.builder().scheduler(advancing).build();
        var link = MemoryDatagramPath.pair("advanced");
        link[0].setDrop(_ -> true);
        var client = DtlsTransport.over(link[0], DtlsConfig.of(DtlsCertificate.generateEcdsa()).withRuntime(runtime));
        var thread = Thread.ofPlatform().start(() -> {
            try {
                client.handshake(DtlsRole.CLIENT, List.of(DtlsCertificate.generateEcdsa().fingerprints().getFirst()),
                        Duration.ofSeconds(30));
            } catch (Throwable _) {
                // the transport is closed at the end of the test
            }
        });
        try {
            var deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos();
            while (link[0].sent() < 2 && System.nanoTime() - deadline < 0) {
                Thread.sleep(2);
            }
            assertEquals(0, advanceBy.get(), "the handshake never scheduled its wake-up");
            assertTrue(link[0].sent() >= 2, "the flight due at the clock's current time was never retransmitted");
        } finally {
            client.close();
            thread.join(Duration.ofSeconds(5));
        }
    }

    @Test
    @DisplayName("blocks without polling while the deterministic clock stands just short of a retransmission")
    void noPollingNearADeadline() throws Exception {
        var inner = Scheduler.deterministic();
        var calls = new AtomicInteger();
        CustomScheduler counting = new CustomScheduler() {
            @Override
            public MonotonicClock clock() {
                return inner.clock();
            }

            @Override
            public Scheduled schedule(long delayNanos, Runnable task) {
                calls.incrementAndGet();
                return inner.schedule(delayNanos, task);
            }
        };
        var runtime = ParleyRuntime.builder().scheduler(counting).build();
        var link = MemoryDatagramPath.pair("standing");
        link[0].setDrop(_ -> true);
        var client = DtlsTransport.over(link[0], DtlsConfig.of(DtlsCertificate.generateEcdsa()).withRuntime(runtime));
        var thread = Thread.ofPlatform().start(() -> {
            try {
                client.handshake(DtlsRole.CLIENT, List.of(DtlsCertificate.generateEcdsa().fingerprints().getFirst()),
                        Duration.ofSeconds(30));
            } catch (Throwable _) {
                // the transport is closed at the end of the test
            }
        });
        try {
            await(() -> link[0].sent() == 1);
            Thread.sleep(100);
            inner.advance(DtlsConfig.DEFAULT_INITIAL_RETRANSMIT.minusNanos(1_000));
            Thread.sleep(100);
            var before = calls.get();
            Thread.sleep(500);
            var during = calls.get() - before;
            assertTrue(during <= 1, "the handshake scheduled " + during + " wake-ups while the clock stood still");
            assertEquals(1, link[0].sent());
            inner.advance(Duration.ofNanos(1_000));
            await(() -> link[0].sent() >= 2);
        } finally {
            client.close();
            thread.join(Duration.ofSeconds(5));
        }
    }
}
