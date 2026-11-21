package com.github.auties00.parley.event;

import com.github.auties00.parley.diagnostics.ContextLogger;

import java.lang.System.Logger.Level;
import java.util.NoSuchElementException;
import java.util.function.Consumer;

/// The [Subscription] of a listener that reads one [EventStream] on a thread of its own.
final class ListenerSubscription implements Subscription {
    private static final System.Logger LOGGER = ContextLogger.of(ListenerSubscription.class);

    /// The stream the listener reads.
    private final EventStream<?> stream;
    /// Whether the listener has neither been closed nor stopped.
    private volatile boolean active;

    /// Creates the subscription of a listener reading `stream`.
    ///
    /// @param active whether the listener is about to read the stream through [#run(Consumer)]; `false` for a
    ///               stream that has already ended with nothing queued, which no thread reads
    ListenerSubscription(EventStream<?> stream, boolean active) {
        this.stream = stream;
        this.active = active;
    }

    /// Hands every event of the stream to `listener` until the stream ends, then closes the stream, which
    /// unregisters it from its source, also when the listener throws an [Error].
    ///
    /// An interrupt of the listener's thread, including an interrupt status the listener itself leaves set, is
    /// cleared and does not end the listener: only [#close()], the end of the stream or an [Error] does.
    ///
    /// @param <E> the event type, the stream's
    @SuppressWarnings("unchecked")
    <E> void run(Consumer<? super E> listener) {
        var events = (EventStream<E>) stream;
        try {
            while (true) {
                E event;
                try {
                    event = events.next();
                } catch (NoSuchElementException ended) {
                    return;
                } catch (InterruptedException interrupted) {
                    continue;
                }
                try {
                    listener.accept(event);
                } catch (RuntimeException exception) {
                    LOGGER.log(Level.WARNING, "an event listener threw", exception);
                }
                // an interrupt status the listener left set would end the iteration before the events still to come;
                // closing the subscription, not an interrupt, is what stops a listener
                Thread.interrupted();
            }
        } finally {
            active = false;
            stream.close();
        }
    }

    @Override
    public long dropped() {
        return stream.dropped();
    }

    @Override
    public boolean isActive() {
        return active;
    }

    @Override
    public void close() {
        active = false;
        stream.close();
    }
}
