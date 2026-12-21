package com.github.auties00.parley.stun;

import java.net.InetSocketAddress;

/// Receives the STUN messages a component reads but does not handle itself, such as the methods, indications and
/// responses of a vendor's extension that arrive beside a standard protocol on the same socket.
///
/// The component calls its receiver on the thread that read the message, one message at a time, even when several
/// threads read for it, and the messages one thread reads in the order they arrived; a receiver that blocks delays
/// every packet behind it. No call starts after the component's `close()` returns. The message is decoded in the
/// component's [StunDialect] and may hold views of the packet's buffer, which is valid only until the call returns;
/// a receiver that keeps the message keeps its [StunMessage#copy()].
///
/// {@snippet lang = java :
/// StunPacketReceiver receiver = (message, source, arrivalNanos) -> {
///     if (message.method().code() == 0x0C1) {
///         pings.answered(message.transactionId(), arrivalNanos);
///     }
/// };
/// }
@FunctionalInterface
public interface StunPacketReceiver {
    /// Handles one message.
    ///
    /// An exception thrown by the receiver is logged by the component and the message is dropped; it never stops the
    /// reading thread.
    ///
    /// @param message      the message, valid only during the call
    /// @param source       the transport address it came from
    /// @param arrivalNanos the [com.github.auties00.parley.net.MonotonicClock#nanos()] at which it was read from the
    ///                     network
    void receive(StunMessage message, InetSocketAddress source, long arrivalNanos);
}
