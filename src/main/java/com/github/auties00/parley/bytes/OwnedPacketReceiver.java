package com.github.auties00.parley.bytes;

import com.github.auties00.parley.net.PacketReceiver;

import java.nio.ByteBuffer;

/// A [PacketReceiver] that can take a packet over instead of borrowing it.
///
/// A transport of Parley's own that hands out a buffer nobody else references, such as the plaintext a DTLS record
/// was just decrypted into, calls [#receiveOwned(ByteBuffer, long)] on a receiver of this type, and the receiver
/// keeps the buffer without copying it. Every other transport, and every other receiver, uses the borrowing
/// [PacketReceiver#receive(ByteBuffer, long)].
public interface OwnedPacketReceiver extends PacketReceiver {
    /// Handles one packet whose buffer the caller hands over: the caller never reads, writes or reuses it again.
    ///
    /// @param packet       the packet, owned by the receiver from now on
    /// @param arrivalNanos the time at which the packet was read from the network, as for
    ///                     [PacketReceiver#receive(ByteBuffer, long)]
    void receiveOwned(ByteBuffer packet, long arrivalNanos);
}
