package com.github.auties00.parley.it;

import com.github.auties00.parley.peer.Configuration;
import com.github.auties00.parley.peer.PeerConnection;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers a connection whose candidate pool cannot start: the pooled agents started before the one whose thread the
/// factory refused are closed, since no connection exists to close them.
@DisplayName("candidate pool start failure")
class CandidatePoolFailureTest {
    @Test
    @DisplayName("ends the threads of the pooled agents already started when a later one cannot start")
    void closesStartedAgents() throws Exception {
        var failures = 0;
        for (var allowed = 1; allowed <= 12; allowed++) {
            var threads = new CopyOnWriteArrayList<Thread>();
            var created = new AtomicInteger();
            var limit = allowed;
            var delegate = Thread.ofVirtual().factory();
            ThreadFactory refusing = task -> {
                if (created.incrementAndGet() > limit) {
                    return null;
                }
                var thread = delegate.newThread(task);
                threads.add(thread);
                return thread;
            };
            var configuration = Configuration.builder()
                    .loopbackCandidates(true)
                    .tcpCandidates(false)
                    .networkStack(LoopbackOnlyStack.create(refusing))
                    .iceCandidatePoolSize(2)
                    .threadFactory(refusing)
                    .build();
            PeerConnection connection;
            try {
                connection = PeerConnection.create(configuration);
            } catch (RuntimeException expected) {
                failures++;
                assertEnded(threads, allowed);
                continue;
            }
            connection.close();
        }
        assertTrue(failures > 0, "no thread budget made the pool fail");
    }

    /// Waits up to five seconds for every thread in `threads` to end.
    private static void assertEnded(List<Thread> threads, int allowed) throws InterruptedException {
        var deadline = System.nanoTime() + 5_000_000_000L;
        for (var thread : threads) {
            thread.join(java.time.Duration.ofNanos(Math.max(1, deadline - System.nanoTime())));
            assertTrue(!thread.isAlive(), "with " + allowed + " threads allowed, a thread of the failed start runs: "
                    + thread + " " + java.util.Arrays.toString(thread.getStackTrace()));
        }
    }
}
