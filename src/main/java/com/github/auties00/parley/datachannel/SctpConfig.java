package com.github.auties00.parley.datachannel;

import java.util.Objects;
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
///
/// @spec https://www.rfc-editor.org/rfc/rfc8841.html RFC 8841: Session Description Protocol (SDP) Offer/Answer Procedures for Stream Control Transmission Protocol (SCTP) over Datagram Transport Layer Security (DTLS) Transport
/// @spec https://www.rfc-editor.org/rfc/rfc8260.html RFC 8260: Stream Schedulers and User Message Interleaving for the Stream Control Transmission Protocol
public record SctpConfig(int localPort, long maxMessageSize, int maxSendBufferSize, long maxReceiveBufferedBytes,
                         long maxReceiveBufferedBytesTotal, boolean messageInterleaving, ThreadFactory threadFactory, long maxBufferedAmount,
                         BiConsumer<? super DataChannel, ? super DataChannelEvent> channelEventListener) {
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

    /// A channel event listener that ignores every event.
    private static final BiConsumer<DataChannel, DataChannelEvent> NO_CHANNEL_EVENTS = (_, _) -> {
    };

    /// Validates the configuration.
    ///
    /// @throws IllegalArgumentException if `localPort` is outside `1` to `65535` or a size is not positive
    public SctpConfig {
        Objects.requireNonNull(threadFactory, "threadFactory");
        Objects.requireNonNull(channelEventListener, "channelEventListener");
        if (localPort < 1 || localPort > 0xFFFF) {
            throw new IllegalArgumentException("localPort must be in 1..65535: " + localPort);
        }
        if (maxMessageSize <= 0 || maxSendBufferSize <= 0 || maxReceiveBufferedBytes <= 0
                || maxReceiveBufferedBytesTotal <= 0 || maxBufferedAmount <= 0) {
            throw new IllegalArgumentException("sizes must be positive");
        }
    }

    /// {@return the default configuration: port 5000, 256 KiB messages, a 2 MB send buffer, 16 MiB per channel
    /// received and buffered for sending, 64 MiB received across the channels, interleaving offered, virtual threads
    /// named `parley-sctp-<n>`, and no channel event listener}
    public static SctpConfig defaults() {
        return new SctpConfig(DEFAULT_PORT, DEFAULT_MAX_MESSAGE_SIZE, DEFAULT_MAX_SEND_BUFFER_SIZE,
                DEFAULT_MAX_RECEIVE_BUFFERED_BYTES, DEFAULT_MAX_RECEIVE_BUFFERED_BYTES_TOTAL, true,
                Thread.ofVirtual().name("parley-sctp-", 0).factory(), DEFAULT_MAX_BUFFERED_AMOUNT, NO_CHANNEL_EVENTS);
    }

    /// {@return a copy using `localPort`}
    ///
    /// @param localPort the local SCTP port
    /// @throws IllegalArgumentException if `localPort` is outside `1` to `65535`
    public SctpConfig withLocalPort(int localPort) {
        return new SctpConfig(localPort, maxMessageSize, maxSendBufferSize, maxReceiveBufferedBytes,
                maxReceiveBufferedBytesTotal, messageInterleaving, threadFactory, maxBufferedAmount, channelEventListener);
    }

    /// {@return a copy accepting messages up to `maxMessageSize` bytes}
    ///
    /// @param maxMessageSize the largest accepted message, positive
    /// @throws IllegalArgumentException if `maxMessageSize` is not positive
    public SctpConfig withMaxMessageSize(long maxMessageSize) {
        return new SctpConfig(localPort, maxMessageSize, maxSendBufferSize, maxReceiveBufferedBytes,
                maxReceiveBufferedBytesTotal, messageInterleaving, threadFactory, maxBufferedAmount, channelEventListener);
    }

    /// {@return a copy with the given send buffer}
    ///
    /// @param maxSendBufferSize the send buffer, positive
    /// @throws IllegalArgumentException if `maxSendBufferSize` is not positive
    public SctpConfig withMaxSendBufferSize(int maxSendBufferSize) {
        return new SctpConfig(localPort, maxMessageSize, maxSendBufferSize, maxReceiveBufferedBytes,
                maxReceiveBufferedBytesTotal, messageInterleaving, threadFactory, maxBufferedAmount, channelEventListener);
    }

    /// {@return a copy with the given per-channel receive bound}
    ///
    /// @param maxReceiveBufferedBytes the receive bound, positive
    /// @throws IllegalArgumentException if `maxReceiveBufferedBytes` is not positive
    public SctpConfig withMaxReceiveBufferedBytes(long maxReceiveBufferedBytes) {
        return new SctpConfig(localPort, maxMessageSize, maxSendBufferSize, maxReceiveBufferedBytes,
                maxReceiveBufferedBytesTotal, messageInterleaving, threadFactory, maxBufferedAmount, channelEventListener);
    }

    /// {@return a copy with the given receive budget of the whole association}
    ///
    /// @param maxReceiveBufferedBytesTotal the bytes every channel together may hold unread, positive
    /// @throws IllegalArgumentException if `maxReceiveBufferedBytesTotal` is not positive
    public SctpConfig withMaxReceiveBufferedBytesTotal(long maxReceiveBufferedBytesTotal) {
        return new SctpConfig(localPort, maxMessageSize, maxSendBufferSize, maxReceiveBufferedBytes,
                maxReceiveBufferedBytesTotal, messageInterleaving, threadFactory, maxBufferedAmount, channelEventListener);
    }

    /// {@return a copy with the given per-channel send bound}
    ///
    /// @param maxBufferedAmount the most bytes a channel may have waiting to be sent, positive
    /// @throws IllegalArgumentException if `maxBufferedAmount` is not positive
    public SctpConfig withMaxBufferedAmount(long maxBufferedAmount) {
        return new SctpConfig(localPort, maxMessageSize, maxSendBufferSize, maxReceiveBufferedBytes,
                maxReceiveBufferedBytesTotal, messageInterleaving, threadFactory, maxBufferedAmount, channelEventListener);
    }

    /// {@return a copy that offers interleaving or not}
    ///
    /// @param messageInterleaving whether to offer I-DATA
    public SctpConfig withMessageInterleaving(boolean messageInterleaving) {
        return new SctpConfig(localPort, maxMessageSize, maxSendBufferSize, maxReceiveBufferedBytes,
                maxReceiveBufferedBytesTotal, messageInterleaving, threadFactory, maxBufferedAmount, channelEventListener);
    }

    /// {@return a copy starting its threads from `threadFactory`}
    ///
    /// @param threadFactory the thread factory
    public SctpConfig withThreadFactory(ThreadFactory threadFactory) {
        return new SctpConfig(localPort, maxMessageSize, maxSendBufferSize, maxReceiveBufferedBytes,
                maxReceiveBufferedBytesTotal, messageInterleaving, threadFactory, maxBufferedAmount, channelEventListener);
    }

    /// {@return a copy telling `channelEventListener` of every channel's events}
    ///
    /// @param channelEventListener the listener, called with the channel's lock held; it must neither block nor call
    ///                             back into the channel
    public SctpConfig withChannelEventListener(
            BiConsumer<? super DataChannel, ? super DataChannelEvent> channelEventListener) {
        return new SctpConfig(localPort, maxMessageSize, maxSendBufferSize, maxReceiveBufferedBytes,
                maxReceiveBufferedBytesTotal, messageInterleaving, threadFactory, maxBufferedAmount, channelEventListener);
    }
}
