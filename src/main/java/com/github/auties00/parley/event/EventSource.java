package com.github.auties00.parley.event;

import com.github.auties00.parley.diagnostics.LogContext;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import com.github.auties00.parley.threads.ContextThreads;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Predicate;

/// The producing side of a family of [EventStream]s: a component keeps its source private, publishes into it and
/// exposes only the streams it opens.
///
/// Every stream gets every event published while it is open. The first stream ever opened also gets the events
/// published since the source was created, up to its capacity, so an application that opens a component's events
/// right after creating it, or after the calls that raise the first events, loses none. Later streams start empty.
/// Each stream is bounded: past the capacity the oldest queued event is dropped and counted in
/// [EventStream#dropped()]. The backlog the first stream starts with may have a smaller bound of its own, for a
/// source of bulky events (media frames) that nobody may ever read; the stream takes the full capacity once opened.
///
/// A source may retain events: an event its retention predicate holds is never dropped, so an event that hands over
/// the only reference to an object still in use (a data channel the peer opened) survives a consumer that falls
/// behind. When a stream is full, the oldest event the predicate does not hold is dropped instead; when it holds every
/// queued event, the stream grows past its capacity. The predicate is asked when an event is queued and again, for
/// the events it held then, whenever a drop is considered, so an event retained while its object is in use becomes
/// droppable once it is not, which keeps the memory bounded by the objects in use; a stream that found every queued
/// event retained searches again only once it doubled, so publishing costs amortized constant time.
/// [#fewestRetained()] lets the component stop producing retained events while no stream takes them.
///
/// A source may coalesce events: with a coalescing key, an event whose key is present replaces a queued, undelivered
/// event with an equal key in every stream, so a consumer that falls behind sees the latest value of a fast-changing
/// quantity (a target bitrate per layer) instead of every intermediate one.
///
/// {@snippet lang = java :
/// private final EventSource<TrackEvent> events = new EventSource<>();
///
/// public EventStream<TrackEvent> events() {
///     return events.open();
/// }
///
/// void onMuted() {
///     events.publish(new TrackEvent.Muted());
/// }
/// }
///
/// # Threading
///
/// Every method is safe for concurrent use; [#publish(Object)] never blocks on a consumer.
///
/// @param <E> the event type
public final class EventSource<E> {
    /// The capacity of each stream of a source created without one.
    public static final int DEFAULT_CAPACITY = 1024;

    /// Guards [#streams], [#backlog] and [#ended].
    private final ReentrantLock lock = new ReentrantLock();
    /// The most events each stream queues.
    private final int capacity;
    /// The most events the backlog queues until a stream claims it.
    private final int backlogCapacity;
    /// The key under which a newer event replaces a queued one.
    private final Function<? super E, Optional<?>> coalescingKey;
    /// Whether an event is never dropped while it holds.
    private final Predicate<? super E> retained;
    /// The streams events are published to, the unclaimed backlog included.
    private final List<EventStream<E>> streams = new ArrayList<>();
    /// The stream that has collected every event since construction, until the first [#open()] claims it.
    private EventStream<E> backlog;
    /// Whether the source has ended.
    private boolean ended;

    /// Creates a source whose streams hold [#DEFAULT_CAPACITY] events each and never coalesce.
    public EventSource() {
        this(DEFAULT_CAPACITY);
    }

    /// Creates a source whose streams hold `capacity` events each and never coalesce.
    ///
    /// @param capacity the most events a stream queues, positive
    /// @throws IllegalArgumentException if `capacity` is not positive
    public EventSource(int capacity) {
        this(capacity, event -> Optional.empty());
    }

    /// Creates a source whose streams hold `capacity` events each and coalesce by `coalescingKey`.
    ///
    /// @param capacity      the most events a stream queues, positive
    /// @param coalescingKey a function giving the key under which an event replaces a queued, undelivered event with
    ///                      an equal key, or an empty optional for an event that is always queued; it must not throw
    /// @throws IllegalArgumentException if `capacity` is not positive
    public EventSource(int capacity, Function<? super E, Optional<?>> coalescingKey) {
        this(capacity, capacity, coalescingKey);
    }

    /// Creates a source whose streams hold `capacity` events each, whose backlog holds `backlogCapacity` events
    /// until the first stream claims it, and that coalesces by `coalescingKey`.
    ///
    /// @param capacity        the most events a stream queues, positive
    /// @param backlogCapacity the most events the backlog queues before the first stream is opened, from `1` to
    ///                        `capacity`
    /// @param coalescingKey   a function giving the key under which an event replaces a queued, undelivered event
    ///                        with an equal key, or an empty optional for an event that is always queued; it must not
    ///                        throw
    /// @throws IllegalArgumentException if `capacity` is not positive or `backlogCapacity` is outside `1` to
    ///                                  `capacity`
    public EventSource(int capacity, int backlogCapacity, Function<? super E, Optional<?>> coalescingKey) {
        this(capacity, backlogCapacity, coalescingKey, event -> false);
    }

    /// Creates a source whose streams hold `capacity` events each, whose backlog holds `backlogCapacity` events
    /// until the first stream claims it, that coalesces by `coalescingKey` and never drops an event `retained` holds.
    ///
    /// @param capacity        the most events a stream queues before it drops one, positive
    /// @param backlogCapacity the most events the backlog queues before the first stream is opened and before it drops
    ///                        one, from `1` to `capacity`
    /// @param coalescingKey   a function giving the key under which an event replaces a queued, undelivered event
    ///                        with an equal key, or an empty optional for an event that is always queued; it must not
    ///                        throw
    /// @param retained        whether a queued event must not be dropped now; asked with the stream's lock held, it
    ///                        must not throw or block, and it must hold only for a bounded number of events at a time
    /// @throws IllegalArgumentException if `capacity` is not positive or `backlogCapacity` is outside `1` to
    ///                                  `capacity`
    public EventSource(int capacity, int backlogCapacity, Function<? super E, Optional<?>> coalescingKey,
                       Predicate<? super E> retained) {
        if (capacity <= 0) {
            throw new IllegalArgumentException("capacity must be positive: " + capacity);
        }
        if (backlogCapacity <= 0 || backlogCapacity > capacity) {
            throw new IllegalArgumentException("backlogCapacity must be between 1 and " + capacity + ": "
                    + backlogCapacity);
        }
        this.capacity = capacity;
        this.backlogCapacity = backlogCapacity;
        this.coalescingKey = Objects.requireNonNull(coalescingKey, "coalescingKey cannot be null");
        this.retained = Objects.requireNonNull(retained, "retained cannot be null");
        this.backlog = new EventStream<>(backlogCapacity, coalescingKey, retained, this::unregister);
        streams.add(backlog);
    }

    /// Opens a stream of the events published from now on.
    ///
    /// The first stream ever opened starts with the events published since the source was created. Once the
    /// source has ended, a new stream is already ended (the first one still delivers the backlog first).
    ///
    /// @return the stream, which the caller should close when done
    public EventStream<E> open() {
        lock.lock();
        try {
            if (backlog != null) {
                var stream = backlog;
                backlog = null;
                stream.raiseCapacity(capacity);
                return stream;
            }
            var stream = newStream();
            if (ended) {
                stream.end();
            } else {
                streams.add(stream);
            }
            return stream;
        } finally {
            lock.unlock();
        }
    }

    /// Opens a stream of the events published from now on that never takes the backlog, for a component's own wait
    /// on its next event: the backlog stays for the first stream the application opens.
    ///
    /// Once the source has ended, the stream is already ended.
    ///
    /// @return the stream, which the caller should close when done
    public EventStream<E> openWithoutBacklog() {
        lock.lock();
        try {
            var stream = newStream();
            if (ended) {
                stream.end();
            } else {
                streams.add(stream);
            }
            return stream;
        } finally {
            lock.unlock();
        }
    }

    /// Hands every event published from now on (the backlog too, if no stream was opened yet) to `listener`, in
    /// order, on one thread `threads` creates.
    ///
    /// The listener reads a stream of its own, bounded like every stream of the source: when it falls behind by more
    /// than the capacity, the oldest queued events are dropped and [Subscription#dropped()] counts them. A listener
    /// that throws a [RuntimeException] is logged and keeps receiving the following events; one that throws any
    /// other [Throwable] is stopped, as [Subscription] describes.
    ///
    /// When the source has already ended and the listener's stream holds no event, no thread is created: the
    /// returned subscription is already inactive and `threads` is not called.
    ///
    /// When the thread cannot be created or started, nothing is registered: the failure propagates and the backlog,
    /// if this call claimed it, stays with the source for the next stream.
    ///
    /// @param listener the listener
    /// @param threads  the factory of the listener's thread; one [ParleyRuntime#asSingleFactory(ParleyThreadRole)]
    ///                 returned starts it from the runtime's [ParleyThreadRole#LISTENER] role
    /// @return the registration, which stops the listener after the event it is handling when closed
    /// @throws IllegalStateException if `threads` returns `null` instead of a thread
    public Subscription addListener(Consumer<? super E> listener, ThreadFactory threads) {
        Objects.requireNonNull(listener, "listener cannot be null");
        Objects.requireNonNull(threads, "threads cannot be null");
        EventStream<E> stream;
        boolean claimedBacklog;
        lock.lock();
        try {
            claimedBacklog = backlog != null;
            stream = open();
        } finally {
            lock.unlock();
        }
        if (stream.isEnded()) {
            stream.close();
            return new ListenerSubscription(stream, false);
        }
        try {
            var subscription = new ListenerSubscription(stream, true);
            var thread = ParleyRuntime.roleThreads(threads, ParleyThreadRole.LISTENER)
                    .newThread(ContextThreads.inherit(() -> subscription.run(listener)));
            if (thread == null) {
                throw new IllegalStateException("the thread factory refused to create a listener thread");
            }
            thread.start();
            return subscription;
        } catch (Throwable failure) {
            release(stream, claimedBacklog);
            throw failure;
        }
    }

    /// Publishes an event to every open stream; ignored once the source has ended.
    ///
    /// @param event the event
    public void publish(E event) {
        Objects.requireNonNull(event, "event cannot be null");
        lock.lock();
        try {
            if (ended) {
                return;
            }
            // an index loop, since the iterator of an enhanced for survives escape analysis here (offer is not
            // inlined) and this runs for every received packet of a raw-packet track
            for (int index = 0, size = streams.size(); index < size; index++) {
                streams.get(index).offer(event);
            }
        } finally {
            lock.unlock();
        }
    }

    /// Ends the source: every stream delivers the events it queued, then ends; idempotent.
    public void end() {
        lock.lock();
        try {
            if (ended) {
                return;
            }
            ended = true;
            for (var stream : streams) {
                stream.end();
            }
            streams.clear();
        } finally {
            lock.unlock();
        }
    }

    /// {@return whether the source has ended}
    public boolean isEnded() {
        lock.lock();
        try {
            return ended;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the fewest retained, undelivered events any stream holds, the unclaimed backlog included: how many
    /// the reader that is furthest ahead has yet to take; `0` without a stream}
    ///
    /// An event counts as retained when the source's predicate held it as it was queued.
    public int fewestRetained() {
        lock.lock();
        try {
            var fewest = Integer.MAX_VALUE;
            for (var stream : streams) {
                fewest = Math.min(fewest, stream.retainedQueued());
            }
            return fewest == Integer.MAX_VALUE ? 0 : fewest;
        } finally {
            lock.unlock();
        }
    }

    /// {@return how many streams events are published to, the unclaimed backlog included}
    int registeredStreams() {
        lock.lock();
        try {
            return streams.size();
        } finally {
            lock.unlock();
        }
    }

    /// {@return a new stream that unregisters itself when closed}
    private EventStream<E> newStream() {
        return new EventStream<>(capacity, coalescingKey, retained, this::unregister);
    }

    /// Gives back a stream nobody will read: the backlog becomes the backlog again, with its own bound, any other
    /// stream is closed.
    ///
    /// @param claimedBacklog whether `stream` was the backlog when it was opened
    private void release(EventStream<E> stream, boolean claimedBacklog) {
        if (!claimedBacklog) {
            stream.close();
            return;
        }
        lock.lock();
        try {
            stream.restrictCapacity(backlogCapacity);
            backlog = stream;
        } finally {
            lock.unlock();
        }
    }

    /// Stops publishing to a closed stream.
    private void unregister(EventStream<E> stream) {
        lock.lock();
        try {
            streams.remove(stream);
            if (backlog == stream) {
                backlog = null;
            }
        } finally {
            lock.unlock();
        }
    }
}
