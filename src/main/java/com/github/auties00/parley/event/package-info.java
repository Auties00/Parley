/// Provides the event streams of Parley's application-level objects: [EventStream], a bounded, blocking stream one
/// consumer reads with `for`, [EventStream#next()] or [EventStream#stream()], [Subscription], the handle of a
/// registered listener, and [EventSource], the producing side a component keeps private.
///
/// The peer connection, its tracks, data channels, DTMF senders and transports expose `events()` returning an
/// [EventStream], and `addListener` returning a [Subscription], which calls a listener in order on a thread of its
/// own. The first stream or listener opened on an object receives everything the object raised since it was
/// created, so opening the stream after the calls that raise the first events loses nothing; every stream and
/// listener is bounded and drops its oldest events when its consumer falls behind, counted by
/// [EventStream#dropped()] and [Subscription#dropped()].
///
/// # End of stream
///
/// Every blocking pull in Parley reports the end of its source the same way, whichever object it reads, so one exit
/// idiom ends every consumer loop:
///
/// - The in-memory sources, [EventStream] and the jitter buffers of `com.github.auties00.parley.jitter`
///   (`VideoFrameAssembler` and `AudioPlayoutBuffer`), throw [java.util.NoSuchElementException] from `next()`, as an
///   exhausted [java.util.Iterator] does, once the source ended: an [EventStream] once its source ended or it was
///   closed and every event queued before was taken, a jitter buffer once it was closed (closing drops what it
///   buffered). A `for` loop over an [EventStream] stops there instead.
/// - The sources read through channel I/O, the data channels and the SCTP transport of
///   `com.github.auties00.parley.datachannel`, throw [java.nio.channels.ClosedChannelException], an
///   [java.io.IOException] like every other failure of their reads. A data channel that discarded received messages
///   throws its `DataChannelReceiveOverflowException` instead, so a loss never reads as the end.
///
/// The timed and non-blocking forms (`next(Duration)`, `poll()`, `receive(Duration)`) report the end the same way:
/// their empty result only ever means that nothing arrived in time, never that the source ended. A pull that
/// started before the source ended and was waiting when it ended wakes up and reports the end.
///
/// Unless otherwise noted, passing `null` to a method or constructor of a type in this package throws
/// [NullPointerException].
package com.github.auties00.parley.event;
