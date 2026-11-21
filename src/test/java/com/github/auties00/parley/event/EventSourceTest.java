package com.github.auties00.parley.event;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the event package: the backlog the first stream receives, bounded drop-oldest queues, coalescing, the end
/// of a source, listeners and closing.
@DisplayName("event streams")
class EventSourceTest {
    @Test
    @DisplayName("the first stream receives the events published before it, later ones start empty")
    void backlog() throws InterruptedException {
        var source = new EventSource<Integer>();
        source.publish(1);
        source.publish(2);
        var first = source.open();
        var second = source.open();
        source.publish(3);
        assertEquals(1, first.next());
        assertEquals(2, first.next());
        assertEquals(3, first.next());
        assertEquals(3, second.next());
        assertTrue(second.next(Duration.ZERO).isEmpty());
    }

    @Test
    @DisplayName("a stream drops its oldest events past the capacity and counts them")
    void bounded() throws InterruptedException {
        var source = new EventSource<Integer>(4);
        try (var stream = source.open()) {
            for (var index = 0; index < 10; index++) {
                source.publish(index);
            }
            assertEquals(6, stream.dropped());
            assertEquals(List.of(6, 7, 8, 9), List.of(stream.next(), stream.next(), stream.next(), stream.next()));
        }
        var unread = new EventSource<Integer>(4);
        for (var index = 0; index < 1000; index++) {
            unread.publish(index);
        }
        try (var late = unread.open()) {
            assertEquals(996, late.dropped(), "an unopened source keeps a bounded backlog");
        }
    }

    @Test
    @DisplayName("a coalesced event replaces the queued one with the same key")
    void coalescing() {
        var source = new EventSource<String>(16, event -> event.startsWith("rate:")
                ? Optional.of(event.substring(5, 6)) : Optional.empty());
        source.publish("rate:a=1");
        source.publish("other");
        source.publish("rate:b=1");
        source.publish("rate:a=2");
        try (var stream = source.open()) {
            assertEquals(List.of("other", "rate:b=1", "rate:a=2"), stream.stream().limit(3).toList());
        }
    }

    @Test
    @DisplayName("ending the source delivers the queued events, then ends every stream")
    void end() throws InterruptedException {
        var source = new EventSource<Integer>();
        var stream = source.open();
        source.publish(1);
        source.end();
        source.publish(2);
        assertFalse(stream.isEnded(), "a queued event is still to be taken");
        assertEquals(1, stream.next());
        assertTrue(stream.isEnded());
        assertThrows(NoSuchElementException.class, stream::next);
        assertThrows(NoSuchElementException.class, () -> stream.next(Duration.ofSeconds(1)),
                "the timed next reports the end as next does, not as a timeout");
        assertTrue(source.open().isEnded(), "a stream opened after the end is ended");
        assertEquals(List.of(), source.open().stream().toList());
    }

    @Test
    @DisplayName("the end wakes a consumer blocked in next and in the iterator")
    void wakes() throws InterruptedException {
        var source = new EventSource<Integer>();
        var stream = source.open();
        var done = new CountDownLatch(1);
        var seen = new CopyOnWriteArrayList<Integer>();
        Thread.ofVirtual().start(() -> {
            for (var event : stream) {
                seen.add(event);
            }
            done.countDown();
        });
        source.publish(7);
        Thread.sleep(20);
        source.end();
        assertTrue(done.await(5, TimeUnit.SECONDS));
        assertEquals(List.of(7), seen);
    }

    @Test
    @DisplayName("a timed next waiting when the source ends throws NoSuchElementException, while an empty result only means the timeout elapsed")
    void timedNextAtEnd() throws InterruptedException {
        var source = new EventSource<Integer>();
        var stream = source.open();
        assertTrue(stream.next(Duration.ofMillis(10)).isEmpty(), "nothing arrived in time");
        var failure = new java.util.concurrent.atomic.AtomicReference<Throwable>();
        var consumer = Thread.ofVirtual().start(() -> {
            try {
                stream.next(Duration.ofSeconds(30));
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        Thread.sleep(20);
        source.end();
        consumer.join(Duration.ofSeconds(5));
        assertTrue(failure.get() instanceof NoSuchElementException, "failure " + failure.get());
    }

    @Test
    @DisplayName("closing a stream discards its events and stops publishing to it")
    void close() throws InterruptedException {
        var source = new EventSource<Integer>();
        var stream = source.open();
        source.publish(1);
        stream.close();
        source.publish(2);
        assertTrue(stream.isEnded());
        assertThrows(NoSuchElementException.class, () -> stream.next(Duration.ZERO));
        stream.close();
    }

    @Test
    @DisplayName("listeners run in order on a thread of the given factory and survive a throwing call")
    void listener() throws InterruptedException {
        var source = new EventSource<Integer>();
        source.publish(1);
        var threads = new AtomicInteger();
        var seen = new CopyOnWriteArrayList<Integer>();
        var done = new CountDownLatch(3);
        var subscription = source.addListener(event -> {
            seen.add(event);
            done.countDown();
            if (event == 2) {
                throw new IllegalStateException("listener failure");
            }
        }, runnable -> {
            threads.incrementAndGet();
            return Thread.ofVirtual().unstarted(runnable);
        });
        source.publish(2);
        source.publish(3);
        assertTrue(done.await(5, TimeUnit.SECONDS));
        assertEquals(List.of(1, 2, 3), seen, "the first listener gets the backlog");
        assertEquals(1, threads.get());
        subscription.close();
        source.publish(4);
        Thread.sleep(20);
        assertEquals(3, seen.size());
        assertThrows(IllegalArgumentException.class, () -> new EventSource<Integer>(0));
    }

    @Test
    @DisplayName("a listener that falls behind loses its oldest events and its subscription counts them")
    void listenerDropped() throws InterruptedException {
        var source = new EventSource<Integer>(4);
        var entered = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        var seen = new CopyOnWriteArrayList<Integer>();
        var all = new CountDownLatch(5);
        try (var subscription = source.addListener(event -> {
            seen.add(event);
            entered.countDown();
            all.countDown();
            try {
                release.await();
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
            }
        }, Thread.ofVirtual().factory())) {
            source.publish(0);
            assertTrue(entered.await(5, TimeUnit.SECONDS));
            for (var index = 1; index < 10; index++) {
                source.publish(index);
            }
            assertEquals(5, subscription.dropped(), "9 events past the one being handled, 4 queued");
            assertTrue(subscription.isActive());
            release.countDown();
            assertTrue(all.await(5, TimeUnit.SECONDS));
            assertEquals(List.of(0, 6, 7, 8, 9), seen);
            subscription.close();
            assertFalse(subscription.isActive());
        }
    }

    @Test
    @DisplayName("a listener that throws an error stops and unregisters, and its subscription turns inactive")
    void listenerError() throws InterruptedException {
        var source = new EventSource<Integer>(4);
        var died = new CountDownLatch(1);
        var uncaught = new java.util.concurrent.atomic.AtomicReference<Throwable>();
        var subscription = source.addListener(event -> {
            throw new AssertionError("listener error " + event);
        }, runnable -> Thread.ofVirtual().uncaughtExceptionHandler((thread, throwable) -> {
            uncaught.set(throwable);
            died.countDown();
        }).unstarted(runnable));
        source.publish(1);
        assertTrue(died.await(5, TimeUnit.SECONDS));
        assertTrue(uncaught.get() instanceof AssertionError, "the error reaches the thread's handler");
        var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (subscription.isActive() && System.nanoTime() < deadline) {
            Thread.sleep(5);
        }
        assertFalse(subscription.isActive());
        for (var index = 0; index < 100; index++) {
            source.publish(index);
        }
        assertEquals(0, subscription.dropped(), "the dead listener's stream no longer takes events");
        subscription.close();
    }

    @Test
    @DisplayName("a subscription turns inactive once its source ended and the listener handled every event")
    void listenerEnd() throws InterruptedException {
        var source = new EventSource<Integer>();
        var seen = new CopyOnWriteArrayList<Integer>();
        var subscription = source.addListener(seen::add, Thread.ofVirtual().factory());
        source.publish(1);
        source.end();
        var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (subscription.isActive() && System.nanoTime() < deadline) {
            Thread.sleep(5);
        }
        assertFalse(subscription.isActive());
        assertEquals(List.of(1), seen);
    }

    @Test
    @DisplayName("a listener added to an ended source with nothing queued is inactive at once and starts no thread")
    void listenerOnEndedSource() throws InterruptedException {
        var source = new EventSource<Integer>();
        source.open().close();
        source.end();
        var threads = new AtomicInteger();
        var subscription = source.addListener(event -> {}, runnable -> {
            threads.incrementAndGet();
            return Thread.ofVirtual().unstarted(runnable);
        });
        assertFalse(subscription.isActive(), "the source ended and nothing is queued");
        assertEquals(0, threads.get(), "no listener thread is created");
        assertEquals(0, subscription.dropped());
        subscription.close();

        var withBacklog = new EventSource<Integer>();
        withBacklog.publish(1);
        withBacklog.end();
        var seen = new CopyOnWriteArrayList<Integer>();
        var delivering = withBacklog.addListener(seen::add, Thread.ofVirtual().factory());
        var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (delivering.isActive() && System.nanoTime() < deadline) {
            Thread.sleep(5);
        }
        assertEquals(List.of(1), seen, "an ended source still delivers its queued backlog");
    }

    @Test
    @DisplayName("an interrupt ends the iteration and keeps the interrupt status")
    void interrupt() throws InterruptedException {
        var source = new EventSource<Integer>();
        var stream = source.open();
        var interrupted = new CountDownLatch(1);
        var thread = Thread.ofVirtual().start(() -> {
            var iterator = stream.iterator();
            assertFalse(iterator.hasNext());
            if (Thread.currentThread().isInterrupted()) {
                interrupted.countDown();
            }
        });
        Thread.sleep(20);
        thread.interrupt();
        assertTrue(interrupted.await(5, TimeUnit.SECONDS));
    }

    @Test
    @DisplayName("bounds the unclaimed backlog separately, then gives the claiming stream the full capacity")
    void smallBacklog() throws InterruptedException {
        var source = new EventSource<Integer>(100, 4, event -> Optional.empty());
        for (var event = 0; event < 10; event++) {
            source.publish(event);
        }
        try (var stream = source.open()) {
            assertEquals(6, stream.dropped(), "the backlog kept only its last four events");
            for (var expected = 6; expected < 10; expected++) {
                assertEquals(expected, stream.next());
            }
            for (var event = 0; event < 50; event++) {
                source.publish(100 + event);
            }
            assertEquals(6, stream.dropped(), "an opened stream queues up to the full capacity");
            assertEquals(100, stream.next());
        }
        assertThrows(IllegalArgumentException.class, () -> new EventSource<Integer>(4, 5, event -> Optional.empty()));
        assertThrows(IllegalArgumentException.class, () -> new EventSource<Integer>(4, 0, event -> Optional.empty()));
    }

    @Test
    @DisplayName("a thread factory that throws leaves the backlog, with its own bound, for the next stream")
    void throwingFactoryKeepsBacklog() throws InterruptedException {
        var source = new EventSource<Integer>(100, 4, event -> Optional.empty());
        source.publish(1);
        source.publish(2);
        assertThrows(RejectedExecutionException.class, () -> source.addListener(event -> {}, runnable -> {
            throw new RejectedExecutionException("bounded factory");
        }));
        for (var event = 3; event <= 8; event++) {
            source.publish(event);
        }
        try (var stream = source.open()) {
            assertEquals(4, stream.dropped(), "the backlog stayed bounded by its own capacity");
            for (var expected = 5; expected <= 8; expected++) {
                assertEquals(Optional.of(expected), stream.next(Duration.ofSeconds(1)));
            }
        }
    }

    @Test
    @DisplayName("a thread that cannot start or a factory that returns null registers nothing")
    void failedStartRegistersNothing() throws InterruptedException {
        var source = new EventSource<Integer>();
        source.publish(1);
        var started = Thread.ofVirtual().unstarted(() -> {});
        started.start();
        started.join();
        assertThrows(IllegalThreadStateException.class, () -> source.addListener(event -> {}, runnable -> started));
        assertThrows(IllegalStateException.class, () -> source.addListener(event -> {}, runnable -> null));
        var stream = source.open();
        assertEquals(Optional.of(1), stream.next(Duration.ofSeconds(1)), "the backlog survived both failures");
        var other = source.openWithoutBacklog();
        assertEquals(2, source.registeredStreams());
        assertThrows(IllegalThreadStateException.class, () -> source.addListener(event -> {}, runnable -> started));
        assertThrows(IllegalStateException.class, () -> source.addListener(event -> {}, runnable -> null));
        assertEquals(2, source.registeredStreams(), "no orphaned stream stays registered");
        source.publish(2);
        source.end();
        assertEquals(2, stream.next());
        assertEquals(2, other.next());
        assertThrows(NoSuchElementException.class, stream::next);
    }

    @Test
    @DisplayName("never drops a retained event: the oldest unretained one goes, or the stream grows past capacity")
    void retained() throws InterruptedException {
        var keep = new java.util.concurrent.atomic.AtomicBoolean(true);
        var source = new EventSource<Integer>(2, 2, event -> Optional.empty(), event -> event < 0 && keep.get());
        var stream = source.open();
        source.publish(-1);
        source.publish(1);
        source.publish(2);
        source.publish(-2);
        source.publish(-3);
        assertEquals(List.of(-1, -2, -3), List.of(stream.next(), stream.next(), stream.next()),
                "the unretained events went first, then the stream grew");
        assertEquals(2, stream.dropped());
        source.publish(-4);
        source.publish(-5);
        keep.set(false);
        source.publish(3);
        assertEquals(List.of(-5, 3), List.of(stream.next(), stream.next()), "a no longer retained event is dropped");
        assertEquals(3, stream.dropped());
    }

    @Test
    @DisplayName("publishes in amortized constant time while a stream holds only retained events")
    void retainedAmortized() throws InterruptedException {
        var tests = new AtomicInteger();
        var source = new EventSource<Integer>(16, 16, event -> Optional.empty(), event -> {
            tests.incrementAndGet();
            return true;
        });
        var stream = source.open();
        var count = 20_000;
        for (var index = 0; index < count; index++) {
            source.publish(index);
        }
        // a search of the whole queue on every publication asks the predicate about count^2 / 2 times
        assertTrue(tests.get() < 4 * count, "predicate asked " + tests.get() + " times for " + count + " events");
        assertEquals(count, source.fewestRetained());
        for (var index = 0; index < count; index++) {
            assertEquals(index, stream.next());
        }
        assertEquals(0, stream.dropped());
        assertEquals(0, source.fewestRetained());
    }

    @Test
    @DisplayName("counts the retained events the reader furthest ahead has yet to take")
    void fewestRetained() throws InterruptedException {
        var source = new EventSource<Integer>(4, 4, event -> Optional.empty(), event -> event < 0);
        assertEquals(0, source.fewestRetained(), "the backlog holds none yet");
        source.publish(-1);
        source.publish(1);
        source.publish(-2);
        assertEquals(2, source.fewestRetained(), "the unclaimed backlog");
        var first = source.open();
        var second = source.open();
        source.publish(-3);
        assertEquals(1, source.fewestRetained(), "the second stream opened after two of them");
        assertEquals(-3, second.next());
        assertEquals(0, source.fewestRetained());
        second.close();
        assertEquals(3, source.fewestRetained());
        first.close();
        assertEquals(0, source.fewestRetained(), "no stream");
    }
}
