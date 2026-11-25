package com.github.auties00.parley.cc;

import java.util.ArrayDeque;
import java.util.List;
import java.util.function.Consumer;
import java.util.concurrent.locks.ReentrantLock;

/// Hands values to a consumer one at a time, in the order they were offered, without holding a lock while the
/// consumer runs.
///
/// A thread that offers a value while another thread is delivering leaves it queued and returns; the delivering
/// thread hands it over once the earlier values are done. A consumer may therefore wait for another thread that
/// offers to the same delivery, or offer to it itself, without deadlocking; such a value is delivered after the
/// consumer returns, never by a nested call. A [RuntimeException] thrown by the consumer is logged and delivery
/// continues with the next value.
///
/// @param <T> the type of the values
final class SerialDelivery<T> {
    private final Consumer<? super T> consumer;
    private final System.Logger logger;
    private final String failureMessage;
    private final ReentrantLock lock;
    /// The values offered and not yet handed to the consumer; guarded by [#lock].
    private final ArrayDeque<T> queue;
    /// Whether a thread is handing queued values to the consumer; guarded by [#lock].
    private boolean delivering;

    /// Creates a delivery.
    ///
    /// @param consumer       the consumer the values go to
    /// @param logger         the logger a consumer failure is logged to
    /// @param failureMessage the message a consumer failure is logged with
    SerialDelivery(Consumer<? super T> consumer, System.Logger logger, String failureMessage) {
        this.consumer = consumer;
        this.logger = logger;
        this.failureMessage = failureMessage;
        this.lock = new ReentrantLock();
        this.queue = new ArrayDeque<>();
    }

    /// Delivers a value, on this thread unless another thread is delivering.
    void offer(T value) {
        if (enqueue(value)) {
            drain();
        }
    }

    /// Queues a value without delivering it, so a caller that queues under its own lock hands values over in the
    /// order it built them.
    ///
    /// @return whether the caller must call [#drain()], after releasing its own locks
    boolean enqueue(T value) {
        lock.lock();
        try {
            queue.addLast(value);
            if (delivering) {
                return false;
            }
            delivering = true;
            return true;
        } finally {
            lock.unlock();
        }
    }

    /// Queues values in list order without delivering them, as [#enqueue(Object)] does.
    ///
    /// @return whether the caller must call [#drain()], after releasing its own locks
    boolean enqueueAll(List<? extends T> values) {
        if (values.isEmpty()) {
            return false;
        }
        lock.lock();
        try {
            for (var index = 0; index < values.size(); index++) {
                queue.addLast(values.get(index));
            }
            if (delivering) {
                return false;
            }
            delivering = true;
            return true;
        } finally {
            lock.unlock();
        }
    }

    /// Hands queued values to the consumer until none is left; called only after [#enqueue(Object)] or
    /// [#enqueueAll(List)] returned `true`.
    void drain() {
        var finished = false;
        try {
            while (true) {
                T next;
                lock.lock();
                try {
                    next = queue.pollFirst();
                    if (next == null) {
                        delivering = false;
                        finished = true;
                        return;
                    }
                } finally {
                    lock.unlock();
                }
                try {
                    consumer.accept(next);
                } catch (RuntimeException exception) {
                    logger.log(System.Logger.Level.WARNING, failureMessage, exception);
                }
            }
        } finally {
            if (!finished) {
                // An error escaped the consumer: the next offer delivers what is left
                lock.lock();
                try {
                    delivering = false;
                } finally {
                    lock.unlock();
                }
            }
        }
    }
}
