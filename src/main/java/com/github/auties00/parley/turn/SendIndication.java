package com.github.auties00.parley.turn;

import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunTransactionId;

import java.net.Inet4Address;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;

/// Frames a Send indication straight into a buffer, without building a [StunMessage] and its attributes: the
/// per-datagram path of a relayed peer that has no channel bound.
///
/// The indication carries `XOR-PEER-ADDRESS`, `DONT-FRAGMENT` when asked for, and `DATA`, in that order, with no
/// `FINGERPRINT`: the bytes [StunMessage#encode(boolean)] writes for the same attributes and transaction id.
///
/// @spec https://www.rfc-editor.org/rfc/rfc8656.html RFC 8656: Traversal Using Relays around NAT (TURN): Relay Extensions to Session Traversal Utilities for NAT (STUN)
/// @spec https://www.rfc-editor.org/rfc/rfc8489.html RFC 8489: Session Traversal Utilities for NAT (STUN)
final class SendIndication {
    /// The message type of a Send indication: method `0x006` with the indication class bits.
    private static final short TYPE = 0x0016;

    /// The STUN header length.
    private static final int HEADER_LENGTH = 20;

    private SendIndication() {
        throw new AssertionError("SendIndication cannot be instantiated");
    }

    /// {@return the length of the indication that carries `dataLength` bytes to `peer`}
    ///
    /// @param peer         the peer, resolved
    /// @param dataLength   the datagram length
    /// @param dontFragment whether `DONT-FRAGMENT` is included
    static int length(InetSocketAddress peer, int dataLength, boolean dontFragment) {
        var address = peer.getAddress() instanceof Inet4Address ? 8 : 20;
        return HEADER_LENGTH + 4 + address + (dontFragment ? 4 : 0) + 4 + ((dataLength + 3) & ~3);
    }

    /// Writes the indication at `destination`'s position, which advances past it; `data`'s remaining bytes are
    /// consumed.
    ///
    /// @param destination  the buffer, with at least [#length(InetSocketAddress,int,boolean)] bytes remaining
    /// @param peer         the peer, resolved
    /// @param dontFragment whether `DONT-FRAGMENT` is included
    /// @param data         the datagram
    static void encodeInto(ByteBuffer destination, InetSocketAddress peer, boolean dontFragment, ByteBuffer data) {
        var address = peer.getAddress();
        if (address == null) {
            throw new IllegalArgumentException("the peer address is unresolved");
        }
        var start = destination.position();
        var dataLength = data.remaining();
        destination.putShort(TYPE)
                .putShort((short) (length(peer, dataLength, dontFragment) - HEADER_LENGTH))
                .putInt(StunMessage.MAGIC_COOKIE);
        StunTransactionId.random().write(destination);
        var raw = address.getAddress();
        destination.putShort((short) StunAttribute.XorPeerAddress.TYPE)
                .putShort((short) (4 + raw.length))
                .put((byte) 0)
                .put((byte) (raw.length == 4 ? 0x01 : 0x02))
                .putShort((short) (peer.getPort() ^ (StunMessage.MAGIC_COOKIE >>> 16)));
        // the address is XORed with the magic cookie, and an IPv6 one with the transaction id after it: the header's
        // bytes 4 to 19
        for (var index = 0; index < raw.length; index++) {
            destination.put((byte) (raw[index] ^ destination.get(start + 4 + index)));
        }
        if (dontFragment) {
            destination.putShort((short) StunAttribute.DontFragment.TYPE).putShort((short) 0);
        }
        destination.putShort((short) StunAttribute.Data.TYPE).putShort((short) dataLength).put(data);
        for (var padding = (-dataLength) & 3; padding > 0; padding--) {
            destination.put((byte) 0);
        }
    }
}
