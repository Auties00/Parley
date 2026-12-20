package com.github.auties00.parley.net;

/// What a thread a layer starts is for, which decides the factory a [ParleyRuntime] creates it with.
///
/// The roles differ in how often their threads wake and how much their latency matters: a reader wakes for every
/// datagram on the path media arrives on, a pacer for every packet it paces, while timers, dispatchers and listeners
/// wake at the rate of protocol events. An application that runs on few processors typically gives [#READER] (and
/// [#PACER] where measurements show it helps) platform threads of a high priority, and every other role virtual
/// threads.
///
/// Each role carries a [name hint][#nameHint()], the prefix [ParleyRuntime#defaults()] names its threads with.
public enum ParleyThreadRole {
    /// The threads that read sockets and stream connections and run the receive path on the datagrams they read:
    /// ICE, TURN and UDP path readers, the readers of ICE-TCP connections and the accept loops of passive ICE-TCP
    /// candidates, and the multicast DNS readers. The latency-critical role: everything a received packet passes
    /// through (ICE, DTLS, SCTP, a data channel's datagram view, a demultiplexer, SRTP) runs on these threads.
    READER("parley-reader-"),

    /// The thread of a pacer, which sends the packets it holds back at the pacing rate.
    PACER("parley-pacer-"),

    /// The threads that run timers: the ICE scheduler and network poller, DTLS retransmissions, the SCTP
    /// association's timer and writer, an RTP session's reports and feedback, the feedback generators, TURN refreshes,
    /// the stall watchdogs of stream writers and the media timeout of a media transport.
    TIMER("parley-timer-"),

    /// The threads that deliver a layer's events serially, in order: the ICE agent's and a media transport's event
    /// dispatchers.
    DISPATCHER("parley-dispatcher-"),

    /// The threads that write the frames queued for a stream connection: ICE-TCP links and TURN over TCP or TLS.
    WRITER("parley-writer-"),

    /// The threads of the listeners registered on an event source, one per listener.
    LISTENER("parley-listener-"),

    /// The threads of work that ends on its own: candidate gathering, name resolution, connection attempts, and the
    /// closing and releasing of resources.
    SHORT_LIVED("parley-task-");

    /// The prefix of the names of this role's threads.
    private final String nameHint;

    /// Creates a role whose threads are named from `nameHint`.
    ParleyThreadRole(String nameHint) {
        this.nameHint = nameHint;
    }

    /// {@return the prefix of the names of this role's threads, such as `parley-reader-`, to which a thread factory
    /// appends a counter}
    ///
    /// {@snippet lang = java :
    /// var readers = Thread.ofPlatform()
    ///         .name(ParleyThreadRole.READER.nameHint(), 0)
    ///         .priority(Thread.MAX_PRIORITY)
    ///         .daemon(true)
    ///         .factory();
    /// }
    public String nameHint() {
        return nameHint;
    }
}
