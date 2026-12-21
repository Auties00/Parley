package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// [IceAgent#close()] waits for the event listener's call in progress, the timer thread and the host socket readers,
/// but only for [IceAgent#CLOSE_THREAD_WAIT], and an interrupt ends that wait at once: a listener that blocks, or
/// waits for a monitor the closer holds, must not hold the close up for good. The threads of the last test linger a
/// while after their work ends, so a close that does not wait for them returns with them still alive.
@DisplayName("closing an ICE agent: the bounded wait for its own threads")
@Timeout(60)
class CloseWaitBoundTest {
    /// The longest a close may take here: the bound plus a margin for a loaded machine.
    private static final Duration CLOSE_LIMIT = IceAgent.CLOSE_THREAD_WAIT.plusSeconds(3);

    /// How long the threads of [#closeAwaitsTimerAndHostReaders()] stay alive after their work ends.
    private static final Duration LINGER = Duration.ofMillis(300);

    private final Object appLock = new Object();

    @Test
    @DisplayName("returns when made holding the monitor the listener takes, and the listener then takes CLOSED")
    void closeUnderListenerMonitor() throws Exception {
        var closedSeen = new CountDownLatch(1);
        var agent = IceTestPeers.loopbackBuilder()
                .tcpCandidates(false)
                .eventListener(event -> {
                    synchronized (appLock) {
                        if (event instanceof IceEvent.StateChanged(var state) && state == IceTransportState.CLOSED) {
                            closedSeen.countDown();
                        }
                    }
                })
                .build();
        var done = new CountDownLatch(1);
        Thread.ofVirtual().start(() -> {
            synchronized (appLock) {
                agent.close();
            }
            done.countDown();
        });
        assertTrue(done.await(CLOSE_LIMIT.toMillis(), TimeUnit.MILLISECONDS),
                "close hung while the listener waited for the closer's monitor");
        assertTrue(closedSeen.await(5, TimeUnit.SECONDS),
                "the listener did not take the change to CLOSED once the closer released the monitor");
    }

    @Test
    @DisplayName("returns while the listener is blocked, and the dispatcher ends once the listener returns")
    void closeWithBlockedListener() throws Exception {
        var release = new CountDownLatch(1);
        var dispatcher = new AtomicReference<Thread>();
        var agent = IceTestPeers.loopbackBuilder()
                .tcpCandidates(false)
                .eventListener(event -> {
                    dispatcher.set(Thread.currentThread());
                    try {
                        release.await();
                    } catch (InterruptedException exception) {
                        Thread.currentThread().interrupt();
                    }
                })
                .build();
        try {
            agent.gather();
            awaitTrue(() -> dispatcher.get() != null, "the listener was never called");
            var started = System.nanoTime();
            agent.close();
            var took = Duration.ofNanos(System.nanoTime() - started);
            assertTrue(took.compareTo(CLOSE_LIMIT) < 0, "close took " + took + " behind a blocked listener");
        } finally {
            release.countDown();
        }
        dispatcher.get().join(Duration.ofSeconds(5));
        assertFalse(dispatcher.get().isAlive(), "the dispatcher did not drain and end after the close");
    }

    @Test
    @DisplayName("ends the wait at once when the closer is interrupted while waiting, and keeps its interrupt status")
    void interruptDuringWait() throws Exception {
        var release = new CountDownLatch(1);
        var called = new CountDownLatch(1);
        var agent = blockedListenerAgent(release, called);
        try {
            agent.gather();
            assertTrue(called.await(5, TimeUnit.SECONDS), "the listener was never called");
            var interruptedAfter = new AtomicBoolean();
            var done = new CountDownLatch(1);
            var closer = Thread.ofPlatform().daemon().start(() -> {
                agent.close();
                interruptedAfter.set(Thread.currentThread().isInterrupted());
                done.countDown();
            });
            // the close waits for nothing else before its timed wait for the agent's threads
            awaitTrue(() -> closer.getState() == Thread.State.TIMED_WAITING || done.getCount() == 0,
                    "the closer never waited");
            assertTrue(done.getCount() > 0, "close returned before the listener's call ended");
            var interrupted = System.nanoTime();
            closer.interrupt();
            assertTrue(done.await(CLOSE_LIMIT.toMillis(), TimeUnit.MILLISECONDS), "close hung after the interrupt");
            var took = Duration.ofNanos(System.nanoTime() - interrupted);
            assertTrue(took.compareTo(IceAgent.CLOSE_THREAD_WAIT.dividedBy(2)) < 0,
                    "the interrupt did not end the wait: close returned " + took + " after it");
            assertTrue(interruptedAfter.get(), "close cleared the closer's interrupt status");
        } finally {
            release.countDown();
        }
    }

    @Test
    @DisplayName("does not wait for the listener when the closer is interrupted already, and keeps its status")
    void interruptedBeforeClose() throws Exception {
        var release = new CountDownLatch(1);
        var called = new CountDownLatch(1);
        var agent = blockedListenerAgent(release, called);
        try {
            agent.gather();
            assertTrue(called.await(5, TimeUnit.SECONDS), "the listener was never called");
            var took = new AtomicLong();
            var interruptedAfter = new AtomicBoolean();
            var closer = Thread.ofVirtual().start(() -> {
                Thread.currentThread().interrupt();
                var started = System.nanoTime();
                agent.close();
                took.set(System.nanoTime() - started);
                interruptedAfter.set(Thread.currentThread().isInterrupted());
            });
            closer.join(CLOSE_LIMIT);
            assertFalse(closer.isAlive(), "close hung");
            assertTrue(Duration.ofNanos(took.get()).compareTo(IceAgent.CLOSE_THREAD_WAIT) < 0,
                    "an interrupted close waited " + Duration.ofNanos(took.get()) + " for the listener");
            assertTrue(interruptedAfter.get(), "close cleared the closer's interrupt status");
        } finally {
            release.countDown();
        }
    }

    @Test
    @DisplayName("returns only once the timer thread and the host socket readers ended")
    void closeAwaitsTimerAndHostReaders() throws Exception {
        var timers = new CopyOnWriteArrayList<Thread>();
        var readers = new CopyOnWriteArrayList<Thread>();
        var runtime = ParleyRuntime.builder()
                .threads(ParleyThreadRole.TIMER, lingering("timer-", timers))
                .threads(ParleyThreadRole.READER, lingering("reader-", readers))
                .build();
        var agent = IceTestPeers.loopbackBuilder()
                .tcpCandidates(false)
                .runtime(runtime)
                .build();
        agent.gather();
        assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(10)), "gathering did not complete");
        assertFalse(timers.isEmpty(), "no timer thread");
        assertFalse(readers.isEmpty(), "no host socket reader");
        agent.close();
        var alive = alive(timers, readers);
        assertTrue(alive.isEmpty(), "close returned with threads of the agent still running: " + alive);
    }

    /// {@return an agent whose listener signals `called` and then blocks until `release`}
    private static IceAgent blockedListenerAgent(CountDownLatch release, CountDownLatch called) {
        return IceTestPeers.loopbackBuilder()
                .tcpCandidates(false)
                .eventListener(event -> {
                    called.countDown();
                    try {
                        release.await();
                    } catch (InterruptedException exception) {
                        Thread.currentThread().interrupt();
                    }
                })
                .build();
    }

    /// {@return a factory of virtual threads that stay alive [#LINGER] after their task returns, interrupted or not,
    /// recorded in `created`}
    private static ThreadFactory lingering(String name, List<Thread> created) {
        var base = Thread.ofVirtual().name(name, 0).factory();
        return task -> {
            var thread = base.newThread(() -> {
                try {
                    task.run();
                } finally {
                    // the close interrupts a host reader, which must still linger for the test to see a close that
                    // does not wait for it
                    var interrupted = Thread.interrupted();
                    var until = System.nanoTime() + LINGER.toNanos();
                    for (var left = LINGER.toNanos(); left > 0; left = until - System.nanoTime()) {
                        try {
                            Thread.sleep(Duration.ofNanos(left));
                        } catch (InterruptedException exception) {
                            interrupted = true;
                        }
                    }
                    if (interrupted) {
                        Thread.currentThread().interrupt();
                    }
                }
            });
            created.add(thread);
            return thread;
        };
    }

    /// {@return the threads of `groups` still alive}
    @SafeVarargs
    private static List<Thread> alive(List<Thread>... groups) {
        return java.util.Arrays.stream(groups).flatMap(List::stream).filter(Thread::isAlive).toList();
    }

    /// Waits up to five seconds for `condition`.
    private static void awaitTrue(java.util.function.BooleanSupplier condition, String message)
            throws InterruptedException {
        var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (!condition.getAsBoolean()) {
            assertTrue(System.nanoTime() < deadline, message);
            Thread.sleep(5);
        }
    }
}
