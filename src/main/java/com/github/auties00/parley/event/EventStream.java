package com.github.auties00.parley.event;

import com.github.auties00.parley.timeout.Timeouts;

import java.time.Duration;
import java.util.ArrayDeque;
import java.util.Iterator;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Optional;
import java.util.Spliterator;
import java.util.Spliterators;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.stream.Stream;
import java.util.stream.StreamSupport;

/// A bounded, blocking stream of one source's events for one consumer.
///
/// An [EventSource] opens the stream; every event the source publishes while the stream is open is queued for it
/// once, in publication order, whatever other streams and listeners do. The queue holds at most the source's
/// capacity: when the consumer falls behind, the oldest queued event is dropped and counted in [#dropped()], so a
/// stream that is opened and never read costs bounded memory. An event the source retains is never dropped: the
/// oldest one it does not retain goes instead, or the queue grows past its capacity; a queue that holds only retained
/// events is searched for a droppable one again only once it doubled, so a publication costs amortized constant time
/// however many retained events wait. The stream ends when its source ends (a closed peer
/// connection, a stopped track) or when it is closed; the events queued before the source ended are still delivered,
/// then [#next()] throws and the iteration stops.
///
/// {@snippet lang = java :
/// try (var events = peerConnection.events()) {
///     for (var event : events) {
///         switch (event) {
///             case PeerConnectionEvent.IceCandidateGathered candidate -> signaling.send(candidate.candidate());
///             case PeerConnectionEvent.ConnectionStateChanged(var state) -> log(state);
///             default -> { }
///         }
///     }
/// }
/// }
///
/// # Threading
///
/// A stream is meant for one consuming thread at a time; [#close()] may be called from any thread and wakes the
/// consumer.
///
/// @param <E> the event type
public final class EventStream<E> implements Iterable<E>, AutoCloseable {
    /// Guards [#queue], [#dropped] and [#ended].
    private final ReentrantLock lock = new ReentrantLock();
    /// Signals a queued event or the end.
    private final Condition available = lock.newCondition();
    /// The undelivered events, oldest first, each with whether the source retained it when it was queued.
    private final ArrayDeque<Queued<E>> queue = new ArrayDeque<>();
    /// The queued events the source retained when they were queued; guarded by [#lock].
    private int retainedQueued;
    /// The queue size below which a full queue is not searched for a droppable event: twice the size at which the
    /// last search found every queued event retained, `0` when none did; guarded by [#lock].
    private int searchFrom;
    /// The most events [#queue] holds; guarded by [#lock].
    private int capacity;
    /// The key under which a newer event replaces a queued, undelivered one; empty for events that are never
    /// replaced.
    private final Function<? super E, Optional<?>> coalescingKey;
    /// Whether a queued event must not be dropped now.
    private final Predicate<? super E> retained;
    /// Unregisters the stream from its source when it is closed.
    private final Consumer<EventStream<E>> onClose;
    /// The events dropped because the queue was full.
    private long dropped;
    /// Whether no further event is queued.
    private boolean ended;

    /// A queued event with whether the source retained it when it was queued.
    ///
    /// @param event    the event
    /// @param retained whether the source's predicate held it when it was queued
    private record Queued<E>(E event, boolean retained) {
    }

    /// Creates a stream; only an [EventSource] does.
    EventStream(int capacity, Function<? super E, Optional<?>> coalescingKey, Predicate<? super E> retained,
                Consumer<EventStream<E>> onClose) {
        this.capacity = capacity;
        this.coalescingKey = coalescingKey;
        this.retained = retained;
        this.onClose = onClose;
    }

    /// Raises the most events the stream queues, as when the source's small backlog is claimed by its first reader.
    ///
    /// @param newCapacity the new capacity, at least the current one
    void raiseCapacity(int newCapacity) {
        lock.lock();
        try {
            capacity = Math.max(capacity, newCapacity);
        } finally {
            lock.unlock();
        }
    }

    /// Lowers the most events the stream queues, as when a claimed backlog goes back to its source unread; the oldest
    /// events past the new capacity are dropped and counted.
    ///
    /// @param newCapacity the new capacity, positive
    void restrictCapacity(int newCapacity) {
        lock.lock();
        try {
            capacity = newCapacity;
            searchFrom = 0;
            while (queue.size() > capacity && dropOldestLocked()) {
                dropped++;
            }
        } finally {
            lock.unlock();
        }
    }

    /// Queues an event, dropping the oldest when the queue is full; ignored once the stream has ended.
    void offer(E event) {
        var key = coalescingKey.apply(event);
        lock.lock();
        try {
            if (ended) {
                return;
            }
            if (key.isPresent()) {
                var iterator = queue.iterator();
                while (iterator.hasNext()) {
                    var queued = iterator.next();
                    if (key.equals(coalescingKey.apply(queued.event()))) {
                        iterator.remove();
                        forget(queued);
                        break;
                    }
                }
            }
            // an event the source did not retain when it was queued is always droppable, so the search is skipped
            // only while every queued event was retained when it was queued
            while (queue.size() >= capacity && (queue.size() >= searchFrom || queue.size() > retainedQueued)) {
                if (dropOldestLocked()) {
                    dropped++;
                } else {
                    searchFrom = 2 * queue.size();
                    break;
                }
            }
            var retain = retained.test(event);
            queue.addLast(new Queued<>(event, retain));
            if (retain) {
                retainedQueued++;
            }
            available.signal();
        } finally {
            lock.unlock();
        }
    }

    /// Removes the oldest queued event that is not retained now; the caller holds [#lock].
    ///
    /// The source's predicate is asked only for the events it retained when they were queued, since one it did not
    /// retain then stays droppable.
    ///
    /// @return whether one was removed; `false` when every queued event is retained
    private boolean dropOldestLocked() {
        var iterator = queue.iterator();
        while (iterator.hasNext()) {
            var queued = iterator.next();
            if (!queued.retained() || !retained.test(queued.event())) {
                iterator.remove();
                forget(queued);
                return true;
            }
        }
        return false;
    }

    /// Accounts for a queued event that left the queue; the caller holds [#lock].
    private void forget(Queued<E> queued) {
        if (queued.retained()) {
            retainedQueued--;
        }
        if (queue.size() < capacity) {
            searchFrom = 0;
        }
    }

    /// Takes the oldest queued event; the caller holds [#lock] and the queue is not empty.
    private E takeLocked() {
        var queued = queue.removeFirst();
        forget(queued);
        return queued.event();
    }

    /// {@return how many queued, undelivered events the source retained when they were queued}
    int retainedQueued() {
        lock.lock();
        try {
            return retainedQueued;
        } finally {
            lock.unlock();
        }
    }

    /// Ends the stream from the source's side; the events already queued are still delivered.
    void end() {
        lock.lock();
        try {
            ended = true;
            available.signalAll();
        } finally {
            lock.unlock();
        }
    }

    /// Waits for the next event.
    ///
    /// The end of the stream follows the [end-of-stream contract][com.github.auties00.parley.event##end-of-stream-heading].
    ///
    /// @return the next event
    /// @throws NoSuchElementException if the stream has ended and every queued event was taken
    /// @throws InterruptedException   if the calling thread is interrupted while waiting
    public E next() throws InterruptedException {
        lock.lockInterruptibly();
        try {
            while (queue.isEmpty()) {
                if (ended) {
                    throw new NoSuchElementException("the event stream has ended");
                }
                available.await();
            }
            return takeLocked();
        } finally {
            lock.unlock();
        }
    }

    /// Waits up to `timeout` for the next event.
    ///
    /// An empty result only means that the timeout elapsed: the end of the stream is reported as by [#next()],
    /// following the [end-of-stream contract][com.github.auties00.parley.event##end-of-stream-heading]. A zero or
    /// negative timeout takes a queued event without waiting.
    ///
    /// @param timeout the longest time to wait
    /// @return the next event, or an empty optional when the timeout elapsed
    /// @throws NoSuchElementException if the stream has ended and every queued event was taken
    /// @throws InterruptedException   if the calling thread is interrupted while waiting
    public Optional<E> next(Duration timeout) throws InterruptedException {
        Objects.requireNonNull(timeout, "timeout cannot be null");
        var left = Timeouts.nanos(timeout);
        lock.lockInterruptibly();
        try {
            while (queue.isEmpty()) {
                if (ended) {
                    throw new NoSuchElementException("the event stream has ended");
                }
                if (left <= 0) {
                    return Optional.empty();
                }
                left = available.awaitNanos(left);
            }
            return Optional.of(takeLocked());
        } finally {
            lock.unlock();
        }
    }

    /// {@return whether the stream has ended, by its source or by [#close()], and every queued event was taken}
    public boolean isEnded() {
        lock.lock();
        try {
            return ended && queue.isEmpty();
        } finally {
            lock.unlock();
        }
    }

    /// {@return how many events were dropped, oldest first, because the consumer fell behind by more than the
    /// source's capacity}
    public long dropped() {
        lock.lock();
        try {
            return dropped;
        } finally {
            lock.unlock();
        }
    }

    /// {@return a sequential stream of the events, blocking for each and ending with this stream}
    ///
    /// Closing the returned stream closes this one. An interrupt while it waits ends it and leaves the thread's
    /// interrupt status set.
    public Stream<E> stream() {
        return StreamSupport.stream(Spliterators.spliteratorUnknownSize(iterator(),
                Spliterator.ORDERED | Spliterator.NONNULL), false).onClose(this::close);
    }

    /// {@return an iterator that blocks in `hasNext()` until an event arrives and stops when the stream ends}
    ///
    /// An interrupt while `hasNext()` waits ends the iteration and leaves the thread's interrupt status set.
    @Override
    public Iterator<E> iterator() {
        return new Iterator<>() {
            /// The event `hasNext()` took, or `null`.
            private E pending;
            /// Whether the iteration has ended.
            private boolean done;

            @Override
            public boolean hasNext() {
                if (pending != null) {
                    return true;
                }
                if (done) {
                    return false;
                }
                try {
                    pending = EventStream.this.next();
                    return true;
                } catch (NoSuchElementException exception) {
                    done = true;
                    return false;
                } catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                    done = true;
                    return false;
                }
            }

            @Override
            public E next() {
                if (!hasNext()) {
                    throw new NoSuchElementException("the event stream has ended");
                }
                var event = pending;
                pending = null;
                return event;
            }
        };
    }

    /// Ends the stream, discards the events still queued and unregisters it from its source; idempotent.
    @Override
    public void close() {
        lock.lock();
        try {
            ended = true;
            queue.clear();
            retainedQueued = 0;
            searchFrom = 0;
            available.signalAll();
        } finally {
            lock.unlock();
        }
        onClose.accept(this);
    }
}
