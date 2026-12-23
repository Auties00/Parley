package com.github.auties00.parley.net;

import java.nio.ByteBuffer;

/// A [PacketReceiver] that can take a packet over instead of borrowing it.
///
/// A transport that hands out a buffer nobody else references, such as the plaintext a DTLS record was just
/// decrypted into, calls [#receiveOwned(ByteBuffer, long)] on a receiver of this type, and the receiver keeps the
/// buffer without copying it. Every other transport, and every other receiver, uses the borrowing
/// [PacketReceiver#receive(ByteBuffer, long)]. Parley's DTLS transport, data channel datagram view and
/// [DatagramDemux] hand over owned buffers this way; a transport of the application's own that decrypts or
/// reassembles into fresh buffers does the same to save the SRTP layer above a copy.
///
/// @implSpec A transport calls [#receiveOwned(ByteBuffer, long)] only with a writable heap buffer it never touches
/// again; a receiver may keep it, modify it, and hand it on owned. A receiver that does not want ownership forwards to
/// [PacketReceiver#receive(ByteBuffer, long)].
public interface OwnedPacketReceiver extends PacketReceiver {
    /// Handles one packet whose buffer the caller hands over: the caller never reads, writes or reuses it again.
    ///
    /// @param packet       the packet, owned by the receiver from now on
    /// @param arrivalNanos the time at which the packet was read from the network, as for
    ///                     [PacketReceiver#receive(ByteBuffer, long)]
    void receiveOwned(ByteBuffer packet, long arrivalNanos);
}
