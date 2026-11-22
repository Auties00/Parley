package com.github.auties00.parley.net;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Resolves names within a timeout through [NetworkStack#resolve(String,Duration)] over a resolver that takes three
/// seconds.
@DisplayName("Name resolution within a timeout")
class BoundedResolutionTest {
    private static final Duration SLOW = Duration.ofSeconds(3);

    @Test
    @DisplayName("fails with SocketTimeoutException at the timeout and interrupts the abandoned lookup")
    void timesOut() throws Exception {
        var stack = new SlowNetworkStack(Thread.ofVirtual().factory(), SLOW);
        var start = System.nanoTime();
        assertThrows(SocketTimeoutException.class, () -> stack.resolve("stun.example.test", Duration.ofMillis(200)));
        assertTrue(System.nanoTime() - start < Duration.ofSeconds(1).toNanos());
        assertTrue(stack.lookupInterrupted.await(2, TimeUnit.SECONDS), "the abandoned lookup kept running");
    }

    @Test
    @DisplayName("returns what the resolver answers within the timeout")
    void answers() throws Exception {
        var stack = new SlowNetworkStack(Thread.ofVirtual().factory(), Duration.ZERO);
        assertEquals(List.of(InetAddress.getLoopbackAddress()), stack.resolve("stun.example.test", Duration.ofSeconds(5)));
    }

    @Test
    @DisplayName("an interrupted caller gets InterruptedIOException with its interrupt status set")
    void interrupted() throws Exception {
        var stack = new SlowNetworkStack(Thread.ofVirtual().factory(), SLOW);
        var failure = new AtomicReference<Throwable>();
        var flagged = new AtomicReference<Boolean>();
        var caller = Thread.ofVirtual().start(() -> {
            try {
                stack.resolve("stun.example.test", Duration.ofMinutes(1));
            } catch (IOException exception) {
                failure.set(exception);
                flagged.set(Thread.currentThread().isInterrupted());
            }
        });
        Thread.sleep(100);
        caller.interrupt();
        caller.join(Duration.ofSeconds(2));
        assertInstanceOf(InterruptedIOException.class, failure.get());
        assertEquals(Boolean.TRUE, flagged.get());
        assertTrue(stack.lookupInterrupted.await(2, TimeUnit.SECONDS));
    }

    @Test
    @DisplayName("fails with IOException when the thread factory refuses the lookup thread")
    void refusedThread() {
        var stack = new SlowNetworkStack(_ -> null, Duration.ZERO);
        assertThrows(IOException.class, () -> stack.resolve("stun.example.test", Duration.ofSeconds(1)));
    }

    @ParameterizedTest
    @ValueSource(strings = {"127.0.0.1", "10.1", "::1", "[::1]", "::ffff:1.2.3.4", "2001:db8::7"})
    @DisplayName("answers an IP literal at once for a zero or negative timeout, with no thread and no lookup")
    void literalWithoutLookup(String literal) throws Exception {
        // The factory refuses every thread and the resolver takes three seconds: only the literal path can answer.
        var stack = new SlowNetworkStack(_ -> null, SLOW);
        var expected = List.of(InetAddress.ofLiteral(literal));
        for (var timeout : List.of(Duration.ZERO, Duration.ofSeconds(-3), Duration.ofMinutes(1))) {
            assertEquals(expected, stack.resolve(literal, timeout));
        }
    }

    @Test
    @DisplayName("reports the clamped wait, not a negative one, when a negative timeout elapses")
    void negativeTimeoutMessage() {
        var stack = new SlowNetworkStack(Thread.ofVirtual().factory(), SLOW);
        var failure = assertThrows(SocketTimeoutException.class,
                () -> stack.resolve("stun.example.test", Duration.ofSeconds(-3)));
        assertEquals("resolving stun.example.test timed out after 0 ms", failure.getMessage());
    }
}
