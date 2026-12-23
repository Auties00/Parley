/// Provides the network plumbing every Parley layer shares: the [PacketReceiver] and [DatagramTransport] contracts
/// packets travel through, the [MonotonicClock] timers read, the [NetworkStack] SPI through which Parley opens
/// every socket, and the [ParleyRuntime] that gives the layers of a stack their clocks and threads.
///
/// Packets are heap [java.nio.ByteBuffer]s positioned at the first byte with the limit at the last. A buffer handed
/// to a [PacketReceiver] is valid only for the duration of the call; a buffer passed to a `send` method may be reused
/// by the caller once the call returns. Times are nanoseconds of a [MonotonicClock] unless a type says otherwise.
///
/// Several protocols can share one path: a [PacketClassifier] tells their datagrams apart by the first byte, as RFC 7983
/// does for STUN, DTLS and RTP, and a [DatagramDemux] splits one [DatagramTransport] into a transport per class, so each
/// protocol's layer runs over a path of its own.
///
/// A [SwitchableDatagramTransport] lets the layers composed over it move to another path while they run, and
/// [PathMigration] does it make-before-break. [OwnedPacketReceiver] is how a layer hands the layer above a buffer
/// it may keep, and [PacketArrivalSink] how an RTP session reports every arrival as primitive values.
///
/// [NetworkStack#system(java.util.concurrent.ThreadFactory)] is the stack backed by the JDK. An application supplies
/// its own stack to route connections through a proxy, to pick the interfaces candidates are gathered on, or to
/// simulate a lossy network in tests.
///
/// # Threads
///
/// A [ParleyRuntime] gives the layers of a composed stack one clock and one thread factory per [ParleyThreadRole].
/// The threads each layer starts, by role:
///
/// | Layer | Threads |
/// |---|---|
/// | ICE agent | [READER][ParleyThreadRole#READER]: one per gathered socket, kept after nomination as fallback paths, plus one per ICE-TCP connection and one accept loop per passive ICE-TCP candidate; [TIMER][ParleyThreadRole#TIMER]: one scheduler, plus a network poller when polls are on; [DISPATCHER][ParleyThreadRole#DISPATCHER]: one; [WRITER][ParleyThreadRole#WRITER]: one per ICE-TCP connection, whose stall watchdog is a TIMER thread; [SHORT_LIVED][ParleyThreadRole#SHORT_LIVED]: gathering, name resolution, connects and closing |
/// | TURN client | READER: one; TIMER: one refresher once allocated; over TCP or TLS, WRITER: one and its TIMER watchdog |
/// | multicast DNS (`.local` candidates) | READER: one per socket; TIMER: transient announcement threads |
/// | DTLS transport | TIMER: none, or one retransmission timer after the handshake returned |
/// | SCTP transport | TIMER: the association's timer and writer; SHORT_LIVED: closing channels, stream resets, queued DCEP messages |
/// | RTP session | TIMER: one |
/// | pacer | [PACER][ParleyThreadRole#PACER]: one |
/// | feedback generators | TIMER: one for each that is started |
/// | event sources | [LISTENER][ParleyThreadRole#LISTENER]: one per listener |
/// | media transport | DISPATCHER: one; TIMER: one, plus its layers' threads |
///
/// # Scheduler
///
/// A runtime given a [Scheduler] ([ParleyRuntime.Builder#scheduler(Scheduler)]) runs the timers of these layers as
/// tasks on it, and they start none of the TIMER and PACER threads above for them:
///
/// | Layer | Timers on the scheduler |
/// |---|---|
/// | ICE agent | the scheduler: check pacing, retransmissions, nomination, consent, keep-alives, gathering watchdogs and TCP timeouts |
/// | DTLS transport | handshake and post-handshake retransmissions, the delayed acknowledgement and the handshake timeout, which the handshaking thread waits for on the scheduler and, whatever the scheduler, on real time as well |
/// | RTP session | reports, feedback, retransmission requests, the reorder delay's releases and membership timeouts |
/// | pacer | every pacing step: a packet the pacer holds back is sent on the scheduler's thread |
///
/// These keep their own threads, still from the runtime's roles: the ICE agent's network poller, the TURN refresher,
/// the stall watchdog of each [stream writer][com.github.auties00.parley.framing.FrameWriter], the multicast DNS
/// announcements, the feedback generators, and a media transport's media timeout. The SCTP association reads the
/// runtime's clock, but its timer thread is the `sctp` library's own and waits on real time, so under a
/// [DeterministicScheduler] its timers fire at that thread's next wake-up after their deadline. Readers, writers,
/// dispatchers and listeners are not timers and never run on the scheduler.
///
/// The receive path starts no thread of its own: ICE, DTLS, SCTP, a data channel's datagram view, a [DatagramDemux],
/// SRTP and an RTP session's receiver all run on the READER thread that read the datagram, so their receivers must
/// not block. An RTP session also delivers the packets its reorder delay held back on its TIMER thread.
///
/// Unless otherwise noted, passing `null` to a method or constructor of a type in this package throws
/// [NullPointerException].
///
/// @spec https://www.rfc-editor.org/rfc/rfc7983.html RFC 7983: Multiplexing Scheme Updates for Secure Real-time Transport Protocol (SRTP) Extension for Datagram Transport Layer Security (DTLS)
package com.github.auties00.parley.net;
