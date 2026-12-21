package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;

import java.util.Objects;
import java.util.OptionalInt;
import java.util.concurrent.ThreadFactory;
import java.util.function.BiConsumer;

/// The configuration of an [SctpTransport].
///
/// @param localPort               the local SCTP port, announced in `a=sctp-port`; `1` to `65535`
/// @param maxMessageSize          the largest message this endpoint accepts, announced in `a=max-message-size`;
///                                positive; a peer that sends a larger one, ignoring the announced limit, has the
///                                association aborted with a Protocol Violation, failing every channel, and the
///                                message is never delivered nor buffered past the limit
/// @param maxSendBufferSize       the bytes the association buffers for sending across every channel, positive; the
///                                association uses at least [#maxBufferedAmount()]
/// @param maxReceiveBufferedBytes the bytes one channel holds received but not yet taken by `receive`, each message
///                                counted at its payload size (two bytes per character for text with any
///                                character beyond one UTF-8 byte) plus 128 bytes for the objects holding it, so
///                                many small or empty messages are bounded too; a message that would take a
///                                channel past it closes that channel with a [DataChannelReceiveOverflowException],
///                                so one slow reader never stalls the others
/// @param maxReceiveBufferedBytesTotal the bytes every channel of the association together holds received but not
///                                yet taken, counted as for `maxReceiveBufferedBytes`, unread messages of closed
///                                channels included; a message that would pass
///                                it evicts the channel holding the most, whose unread messages are discarded and
///                                which fails with a [DataChannelReceiveOverflowException]; positive
/// @param messageInterleaving     whether to offer RFC 8260 user message interleaving (I-DATA); it is used when
///                                the peer offers it too, and the messages of different channels are then sent in
///                                turn, a new one starting only while the messages already started fit in half the
///                                receive window the peer announced, so the peer can always complete them; a
///                                message that fits one fragment is sent whatever that limit, so a short message
///                                never waits for a long one on another channel
/// @param threadFactory           the factory of every thread the transport starts: the SCTP association's
///                                timer and writer, the threads that close channels, and those that send a DCEP
///                                message the association's send buffer had no room for
/// @param maxBufferedAmount       the most bytes one channel may have waiting to be sent; a send beyond it fails
///                                with [DataChannelBufferFullException], positive
/// @param channelEventListener    told of every [DataChannelEvent] of every channel of the association, in order per
///                                channel, before the channel's own [DataChannel#events()] streams see it; it is called
///                                with the channel's lock held, so it must neither block nor call back into the
///                                channel (a `PeerConnection` instead calls the listener of its configuration on a
///                                thread of its own, where it may do both)
/// @param identity                the implementation the association declares in its state cookies (see
///                                [SctpIdentity])
/// @param zeroChecksum            whether to offer the RFC 9653 zero checksum with DTLS as the alternate error
///                                detection method; it is used when the peer offers it too, and then the packets
///                                carry no CRC32C, whose job the DTLS record authentication does. Turn it off over a
///                                lower layer that does not authenticate every packet, or to send an `INIT` without
///                                the parameter
/// @param mtu                     the largest SCTP packet the association sends, in bytes, from [#MIN_MTU] to
///                                `65535`; empty to take the transport's [DatagramTransport#maxDatagramSize()],
///                                kept between [#MIN_MTU] and [#DEFAULT_MTU]. A value above what the transport
///                                below carries makes the association lose every packet that large
/// @param announcedStreams        the incoming and outgoing streams the association announces in its `INIT`, `1` to
///                                `65535`; a channel's stream id must stay below the number both sides announce
/// @param clock                   the clock every protocol timer of the association (retransmission, delayed
///                                acknowledgement, heartbeat, shutdown, message lifetimes) is measured on, and the
///                                one the arrival time of every received message is read from
///
/// @spec https://www.rfc-editor.org/rfc/rfc8841.html RFC 8841: Session Description Protocol (SDP) Offer/Answer Procedures for Stream Control Transmission Protocol (SCTP) over Datagram Transport Layer Security (DTLS) Transport
/// @spec https://www.rfc-editor.org/rfc/rfc9653.html RFC 9653: Zero Checksum for the Stream Control Transmission Protocol
/// @spec https://www.rfc-editor.org/rfc/rfc9260.html RFC 9260: Stream Control Transmission Protocol
/// @spec https://www.rfc-editor.org/rfc/rfc8260.html RFC 8260: Stream Schedulers and User Message Interleaving for the Stream Control Transmission Protocol
public record SctpConfig(int localPort, long maxMessageSize, int maxSendBufferSize, long maxReceiveBufferedBytes,
                         long maxReceiveBufferedBytesTotal, boolean messageInterleaving, ThreadFactory threadFactory, long maxBufferedAmount,
                         BiConsumer<? super DataChannel, ? super DataChannelEvent> channelEventListener,
                         SctpIdentity identity, boolean zeroChecksum, OptionalInt mtu, int announcedStreams,
                         MonotonicClock clock) {
    /// The SCTP port WebRTC endpoints use by default.
    public static final int DEFAULT_PORT = 5000;

    /// The default largest accepted message: 256 KiB.
    public static final long DEFAULT_MAX_MESSAGE_SIZE = 256 * 1024;

    /// The default send buffer: about 2 MB.
    public static final int DEFAULT_MAX_SEND_BUFFER_SIZE = 2_000_000;

    /// The default per-channel receive bound: 16 MiB.
    public static final long DEFAULT_MAX_RECEIVE_BUFFERED_BYTES = 16L * 1024 * 1024;

    /// The default receive budget of the whole association: 64 MiB, four channels at their own bound.
    public static final long DEFAULT_MAX_RECEIVE_BUFFERED_BYTES_TOTAL = 64L * 1024 * 1024;

    /// The default per-channel send bound: 16 MiB, the queue browsers allow a channel before `send()` throws.
    public static final long DEFAULT_MAX_BUFFERED_AMOUNT = 16L * 1024 * 1024;

    /// The largest SCTP packet the association sends by default, chosen to fit an IPv6 minimum MTU after DTLS, UDP
    /// and IP headers.
    public static final int DEFAULT_MTU = 1191;

    /// The smallest SCTP packet size the association may be limited to.
    public static final int MIN_MTU = 500;

    /// The streams the association announces by default, every one a data channel can use.
    public static final int DEFAULT_ANNOUNCED_STREAMS = 65535;

    /// The default thread factory, shared by every configuration that keeps it, so [#withRuntime(ParleyRuntime)] tells
    /// it apart from one set on purpose.
    private static final ThreadFactory DEFAULT_THREAD_FACTORY = Thread.ofVirtual().name("parley-sctp-", 0).factory();

    /// A channel event listener that ignores every event.
    private static final BiConsumer<DataChannel, DataChannelEvent> NO_CHANNEL_EVENTS = (_, _) -> {
    };

    /// Validates the configuration.
    ///
    /// @throws IllegalArgumentException if `localPort` is outside `1` to `65535`, a size is not positive, `mtu` is
    ///                                  outside [#MIN_MTU] to `65535`, or `announcedStreams` is outside `1` to `65535`
    public SctpConfig {
        Objects.requireNonNull(threadFactory, "threadFactory");
        Objects.requireNonNull(clock, "clock");
        Objects.requireNonNull(channelEventListener, "channelEventListener");
        Objects.requireNonNull(identity, "identity");
        Objects.requireNonNull(mtu, "mtu");
        if (mtu.isPresent() && (mtu.getAsInt() < MIN_MTU || mtu.getAsInt() > 0xFFFF)) {
            throw new IllegalArgumentException("mtu must be in " + MIN_MTU + "..65535: " + mtu.getAsInt());
        }
        if (announcedStreams < 1 || announcedStreams > 0xFFFF) {
            throw new IllegalArgumentException("announcedStreams must be in 1..65535: " + announcedStreams);
        }
        if (localPort < 1 || localPort > 0xFFFF) {
            throw new IllegalArgumentException("localPort must be in 1..65535: " + localPort);
        }
        if (maxMessageSize <= 0 || maxSendBufferSize <= 0 || maxReceiveBufferedBytes <= 0
                || maxReceiveBufferedBytesTotal <= 0 || maxBufferedAmount <= 0) {
            throw new IllegalArgumentException("sizes must be positive");
        }
    }

    /// {@return the default configuration: port 5000, 256 KiB messages, a 2 MB send buffer, 16 MiB per channel
    /// received and buffered for sending, 64 MiB received across the channels, interleaving and the zero checksum
    /// offered, virtual threads named `parley-sctp-<n>`, no channel event listener, the [SctpIdentity#DEFAULT]
    /// identity, the packet size taken from the transport, 65,535 streams announced and the system clock}
    public static SctpConfig defaults() {
        return new SctpConfig(DEFAULT_PORT, DEFAULT_MAX_MESSAGE_SIZE, DEFAULT_MAX_SEND_BUFFER_SIZE,
                DEFAULT_MAX_RECEIVE_BUFFERED_BYTES, DEFAULT_MAX_RECEIVE_BUFFERED_BYTES_TOTAL, true,
                DEFAULT_THREAD_FACTORY, DEFAULT_MAX_BUFFERED_AMOUNT, NO_CHANNEL_EVENTS,
                SctpIdentity.DEFAULT, true, OptionalInt.empty(), DEFAULT_ANNOUNCED_STREAMS, MonotonicClock.system());
    }

    /// {@return a copy using `localPort`}
    ///
    /// @param localPort the local SCTP port
    /// @throws IllegalArgumentException if `localPort` is outside `1` to `65535`
    public SctpConfig withLocalPort(int localPort) {
        return new SctpConfig(localPort, maxMessageSize, maxSendBufferSize, maxReceiveBufferedBytes,
                maxReceiveBufferedBytesTotal, messageInterleaving, threadFactory, maxBufferedAmount, channelEventListener,
                identity, zeroChecksum, mtu, announcedStreams, clock);
    }

    /// {@return a copy accepting messages up to `maxMessageSize` bytes}
    ///
    /// @param maxMessageSize the largest accepted message, positive
    /// @throws IllegalArgumentException if `maxMessageSize` is not positive
    public SctpConfig withMaxMessageSize(long maxMessageSize) {
        return new SctpConfig(localPort, maxMessageSize, maxSendBufferSize, maxReceiveBufferedBytes,
                maxReceiveBufferedBytesTotal, messageInterleaving, threadFactory, maxBufferedAmount, channelEventListener,
                identity, zeroChecksum, mtu, announcedStreams, clock);
    }

    /// {@return a copy with the given send buffer}
    ///
    /// @param maxSendBufferSize the send buffer, positive
    /// @throws IllegalArgumentException if `maxSendBufferSize` is not positive
    public SctpConfig withMaxSendBufferSize(int maxSendBufferSize) {
        return new SctpConfig(localPort, maxMessageSize, maxSendBufferSize, maxReceiveBufferedBytes,
                maxReceiveBufferedBytesTotal, messageInterleaving, threadFactory, maxBufferedAmount, channelEventListener,
                identity, zeroChecksum, mtu, announcedStreams, clock);
    }

    /// {@return a copy with the given per-channel receive bound}
    ///
    /// @param maxReceiveBufferedBytes the receive bound, positive
    /// @throws IllegalArgumentException if `maxReceiveBufferedBytes` is not positive
    public SctpConfig withMaxReceiveBufferedBytes(long maxReceiveBufferedBytes) {
        return new SctpConfig(localPort, maxMessageSize, maxSendBufferSize, maxReceiveBufferedBytes,
                maxReceiveBufferedBytesTotal, messageInterleaving, threadFactory, maxBufferedAmount, channelEventListener,
                identity, zeroChecksum, mtu, announcedStreams, clock);
    }

    /// {@return a copy with the given receive budget of the whole association}
    ///
    /// @param maxReceiveBufferedBytesTotal the bytes every channel together may hold unread, positive
    /// @throws IllegalArgumentException if `maxReceiveBufferedBytesTotal` is not positive
    public SctpConfig withMaxReceiveBufferedBytesTotal(long maxReceiveBufferedBytesTotal) {
        return new SctpConfig(localPort, maxMessageSize, maxSendBufferSize, maxReceiveBufferedBytes,
                maxReceiveBufferedBytesTotal, messageInterleaving, threadFactory, maxBufferedAmount, channelEventListener,
                identity, zeroChecksum, mtu, announcedStreams, clock);
    }

    /// {@return a copy with the given per-channel send bound}
    ///
    /// @param maxBufferedAmount the most bytes a channel may have waiting to be sent, positive
    /// @throws IllegalArgumentException if `maxBufferedAmount` is not positive
    public SctpConfig withMaxBufferedAmount(long maxBufferedAmount) {
        return new SctpConfig(localPort, maxMessageSize, maxSendBufferSize, maxReceiveBufferedBytes,
                maxReceiveBufferedBytesTotal, messageInterleaving, threadFactory, maxBufferedAmount, channelEventListener,
                identity, zeroChecksum, mtu, announcedStreams, clock);
    }

    /// {@return a copy that offers interleaving or not}
    ///
    /// @param messageInterleaving whether to offer I-DATA
    public SctpConfig withMessageInterleaving(boolean messageInterleaving) {
        return new SctpConfig(localPort, maxMessageSize, maxSendBufferSize, maxReceiveBufferedBytes,
                maxReceiveBufferedBytesTotal, messageInterleaving, threadFactory, maxBufferedAmount, channelEventListener,
                identity, zeroChecksum, mtu, announcedStreams, clock);
    }

    /// {@return a copy starting its threads from `threadFactory`}
    ///
    /// @param threadFactory the thread factory
    public SctpConfig withThreadFactory(ThreadFactory threadFactory) {
        return new SctpConfig(localPort, maxMessageSize, maxSendBufferSize, maxReceiveBufferedBytes,
                maxReceiveBufferedBytesTotal, messageInterleaving, threadFactory, maxBufferedAmount, channelEventListener,
                identity, zeroChecksum, mtu, announcedStreams, clock);
    }

    /// {@return a copy starting its threads from `runtime` when the thread factory is still the default one, and
    /// measuring its time on the runtime's clock when the clock is still the system clock}
    ///
    /// The configuration then holds the runtime's [single factory][ParleyRuntime#asSingleFactory(ParleyThreadRole)] of
    /// [ParleyThreadRole#TIMER], from which the transport also finds the runtime's other roles: the association's
    /// timer and writer come from [ParleyThreadRole#TIMER], the threads of the listeners from
    /// [ParleyThreadRole#LISTENER] and the threads that end on their own from [ParleyThreadRole#SHORT_LIVED]. A
    /// factory set with [#withThreadFactory(ThreadFactory)], before or after this call, wins over the runtime's; it
    /// then creates every thread of the transport. A clock set with [#withClock(MonotonicClock)] wins over the
    /// runtime's [ParleyRuntime#clock()] the same way.
    ///
    /// @param runtime the runtime
    public SctpConfig withRuntime(ParleyRuntime runtime) {
        Objects.requireNonNull(runtime, "runtime cannot be null");
        var runtimeClock = clock == MonotonicClock.system() ? runtime.clock() : clock;
        var runtimeThreads = threadFactory == DEFAULT_THREAD_FACTORY
                ? runtime.asSingleFactory(ParleyThreadRole.TIMER) : threadFactory;
        return new SctpConfig(localPort, maxMessageSize, maxSendBufferSize, maxReceiveBufferedBytes,
                maxReceiveBufferedBytesTotal, messageInterleaving, runtimeThreads, maxBufferedAmount,
                channelEventListener, identity, zeroChecksum, mtu, announcedStreams, runtimeClock);
    }

    /// {@return a copy measuring every protocol timer and message arrival on `clock`}
    ///
    /// The association's timer thread sleeps on real time for the interval the clock says is left before the next
    /// timer, then reads the clock again; a clock that does not follow real time, such as a simulation's, therefore
    /// fires a timer at that thread's first wake-up after the clock passed the timer's deadline.
    ///
    /// @param clock the clock
    public SctpConfig withClock(MonotonicClock clock) {
        return new SctpConfig(localPort, maxMessageSize, maxSendBufferSize, maxReceiveBufferedBytes,
                maxReceiveBufferedBytesTotal, messageInterleaving, threadFactory, maxBufferedAmount, channelEventListener,
                identity, zeroChecksum, mtu, announcedStreams, clock);
    }

    /// {@return a copy telling `channelEventListener` of every channel's events}
    ///
    /// @param channelEventListener the listener, called with the channel's lock held; it must neither block nor call
    ///                             back into the channel
    public SctpConfig withChannelEventListener(
            BiConsumer<? super DataChannel, ? super DataChannelEvent> channelEventListener) {
        return new SctpConfig(localPort, maxMessageSize, maxSendBufferSize, maxReceiveBufferedBytes,
                maxReceiveBufferedBytesTotal, messageInterleaving, threadFactory, maxBufferedAmount, channelEventListener,
                identity, zeroChecksum, mtu, announcedStreams, clock);
    }

    /// {@return a copy declaring `identity` in its state cookies}
    ///
    /// @param identity the implementation identity
    public SctpConfig withIdentity(SctpIdentity identity) {
        return new SctpConfig(localPort, maxMessageSize, maxSendBufferSize, maxReceiveBufferedBytes,
                maxReceiveBufferedBytesTotal, messageInterleaving, threadFactory, maxBufferedAmount, channelEventListener,
                identity, zeroChecksum, mtu, announcedStreams, clock);
    }

    /// {@return a copy that offers the zero checksum or not}
    ///
    /// @param zeroChecksum whether to offer the RFC 9653 zero checksum with DTLS as the alternate error detection
    ///                     method
    /// @spec https://www.rfc-editor.org/rfc/rfc9653.html RFC 9653: Zero Checksum for the Stream Control Transmission Protocol
    public SctpConfig withZeroChecksum(boolean zeroChecksum) {
        return new SctpConfig(localPort, maxMessageSize, maxSendBufferSize, maxReceiveBufferedBytes,
                maxReceiveBufferedBytesTotal, messageInterleaving, threadFactory, maxBufferedAmount, channelEventListener,
                identity, zeroChecksum, mtu, announcedStreams, clock);
    }

    /// {@return a copy that sends SCTP packets of at most `mtu` bytes, whatever the transport below reports}
    ///
    /// @param mtu the largest SCTP packet, [#MIN_MTU] to `65535`
    /// @throws IllegalArgumentException if `mtu` is out of range
    public SctpConfig withMtu(int mtu) {
        return new SctpConfig(localPort, maxMessageSize, maxSendBufferSize, maxReceiveBufferedBytes,
                maxReceiveBufferedBytesTotal, messageInterleaving, threadFactory, maxBufferedAmount, channelEventListener,
                identity, zeroChecksum, OptionalInt.of(mtu), announcedStreams, clock);
    }

    /// {@return a copy that takes its packet size from the transport below, as the default does}
    public SctpConfig withTransportMtu() {
        return new SctpConfig(localPort, maxMessageSize, maxSendBufferSize, maxReceiveBufferedBytes,
                maxReceiveBufferedBytesTotal, messageInterleaving, threadFactory, maxBufferedAmount, channelEventListener,
                identity, zeroChecksum, OptionalInt.empty(), announcedStreams, clock);
    }

    /// {@return a copy announcing `announcedStreams` incoming and outgoing streams}
    ///
    /// @param announcedStreams the streams, `1` to `65535`
    /// @throws IllegalArgumentException if `announcedStreams` is out of range
    public SctpConfig withAnnouncedStreams(int announcedStreams) {
        return new SctpConfig(localPort, maxMessageSize, maxSendBufferSize, maxReceiveBufferedBytes,
                maxReceiveBufferedBytesTotal, messageInterleaving, threadFactory, maxBufferedAmount, channelEventListener,
                identity, zeroChecksum, mtu, announcedStreams, clock);
    }
}
