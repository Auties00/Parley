package com.github.auties00.parley.turn;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.SlowNetworkStack;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.SocketTimeoutException;
import java.time.Duration;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Connects TURN clients through a stack whose resolver is slow or whose thread factory refuses a thread.
@DisplayName("TurnClient.connect setup")
class TurnSetupTest {
    private static final TurnCredentials CREDENTIALS = new TurnCredentials("user", "secret");

    @Test
    @DisplayName("counts the server's name resolution against the connect timeout")
    void resolutionCountsAgainstTimeout() {
        var stack = new SlowNetworkStack(Thread.ofVirtual().factory(), Duration.ofSeconds(3));
        var start = System.nanoTime();
        assertThrows(SocketTimeoutException.class, () -> TurnClient.connect(
                new TurnServer("turn.example.test", 3478, TurnTransport.UDP), CREDENTIALS, stack,
                MonotonicClock.system(), Duration.ofMillis(200)));
        var elapsed = Duration.ofNanos(System.nanoTime() - start);
        assertTrue(elapsed.compareTo(Duration.ofSeconds(1)) < 0, "connect took " + elapsed.toMillis() + " ms");
    }

    @Test
    @DisplayName("closes the socket it bound when the reading thread is refused")
    void readerRefused() {
        var calls = new AtomicInteger();
        ThreadFactory threads = task -> calls.incrementAndGet() == 2 ? null : Thread.ofVirtual().unstarted(task);
        var stack = new SlowNetworkStack(threads, Duration.ZERO);
        assertThrows(IllegalStateException.class, () -> TurnClient.connect(
                new TurnServer("turn.example.test", 3478, TurnTransport.UDP), CREDENTIALS, stack,
                MonotonicClock.system(), Duration.ofSeconds(1)));
        assertTrue(!stack.endpointsClosed.isEmpty(), "nothing was bound");
        assertTrue(stack.endpointsClosed.getFirst().get(), "the bound socket leaked");
    }
}
