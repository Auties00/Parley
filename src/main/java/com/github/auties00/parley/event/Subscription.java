package com.github.auties00.parley.event;

/// A listener registered on a source of events, the handle every `addListener` method returns.
///
/// The listener reads a bounded [EventStream] of its own on a thread of its own: when it falls behind by more than
/// the source's capacity (a listener that blocks on a signaling write, a decoder or a lock), the oldest queued events
/// are dropped, and [#dropped()] counts them. Closing the subscription stops the listener after the event it is
/// handling; the listener's thread then ends.
///
/// A [RuntimeException] the listener throws is logged and the listener keeps receiving the following events. Any
/// other [Throwable] (an [Error]) ends the listener: its stream is closed and unregistered from the source, the
/// subscription becomes inactive, and the throwable reaches the uncaught-exception handler of the listener's thread.
///
/// # Threading
///
/// Every method is safe for concurrent use.
public sealed interface Subscription extends AutoCloseable permits ListenerSubscription {
    /// {@return how many events were dropped, oldest first, because the listener fell behind by more than the
    /// source's capacity}
    ///
    /// The count stops growing once the subscription is inactive.
    long dropped();

    /// {@return whether the listener still receives events}
    ///
    /// A subscription becomes inactive when it is closed, when its source has ended and the listener has handled
    /// every queued event, or when the listener threw a [Throwable] other than a [RuntimeException]; it never
    /// becomes active again.
    boolean isActive();

    /// Stops the listener after the event it is handling, discarding the events still queued; idempotent, and never
    /// throws.
    @Override
    void close();
}
