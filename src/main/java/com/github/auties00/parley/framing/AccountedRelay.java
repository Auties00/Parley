package com.github.auties00.parley.framing;

import com.github.auties00.parley.turn.TurnAllocation;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;

/// Relays a datagram through a [TurnAllocation] with the [FrameWriter.Accounting] of its sender, for a sender outside
/// the allocation's package.
///
/// The public send of an allocation takes no accounting, since [FrameWriter] is not API, and the send that takes one
/// is package-private; the allocation's class [installs][#install(Sender)] that send here when it is initialized, so
/// the accounting reaches the frame as a plain argument and a relayed datagram costs its sender no allocation.
public final class AccountedRelay {
    /// The accounted send of [TurnAllocation], installed by its static initializer.
    private static volatile Sender sender;

    /// Not instantiated.
    private AccountedRelay() {
    }

    /// Installs the accounted send of [TurnAllocation].
    ///
    /// @param sender the send
    public static void install(Sender sender) {
        AccountedRelay.sender = sender;
    }

    /// Relays one datagram to a peer, as [TurnAllocation#send(ByteBuffer,InetSocketAddress)] does, reporting to
    /// `accounting` whether its frame was written or discarded when the connection to the server is a stream.
    ///
    /// @param allocation the allocation
    /// @param data       the datagram, its remaining bytes
    /// @param peer       the peer's address
    /// @param accounting told once the frame was written or discarded, with the datagram's length, or `null` for
    ///                   none; not told when this method throws, or over UDP
    /// @throws IOException if the send of the allocation fails
    public static void send(TurnAllocation allocation, ByteBuffer data, InetSocketAddress peer,
                            FrameWriter.Accounting accounting) throws IOException {
        sender.send(allocation, data, peer, accounting);
    }

    /// The accounted send of an allocation.
    @FunctionalInterface
    public interface Sender {
        /// Relays one datagram to a peer.
        ///
        /// @param allocation the allocation
        /// @param data       the datagram, its remaining bytes
        /// @param peer       the peer's address
        /// @param accounting the accounting of the frame, or `null` for none
        /// @throws IOException if the send of the allocation fails
        void send(TurnAllocation allocation, ByteBuffer data, InetSocketAddress peer, FrameWriter.Accounting accounting)
                throws IOException;
    }
}
