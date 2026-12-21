package com.github.auties00.parley.stun;

import java.nio.ByteBuffer;

/// Decodes and encodes the value of one [StunAttribute.Custom] attribute type, for a [StunDialect].
///
/// A codec handles the value only: [StunMessage] writes the type, the length and the padding around it, and reads
/// them before calling [#decode(int,ByteBuffer,StunTransactionId)]. A dialect resolves the codec of a type in
/// constant time when a message is decoded, so the codec is called only for the attributes of its type.
///
/// {@snippet lang = java :
/// record SessionTag(long tag) implements StunAttribute.Custom {
///     static final int TYPE = 0x4021;
///
///     @Override
///     public int type() {
///         return TYPE;
///     }
/// }
///
/// final class SessionTagCodec implements StunAttributeCodec<SessionTag> {
///     @Override
///     public SessionTag decode(int type, ByteBuffer value, StunTransactionId transactionId) throws StunFormatException {
///         if (value.remaining() != 8) {
///             throw new StunFormatException("session tag of " + value.remaining() + " bytes");
///         }
///         return new SessionTag(value.getLong(value.position()));
///     }
///
///     @Override
///     public int encodedLength(SessionTag attribute) {
///         return 8;
///     }
///
///     @Override
///     public void encode(SessionTag attribute, ByteBuffer destination, StunTransactionId transactionId) {
///         destination.putLong(attribute.tag());
///     }
/// }
///
/// StunDialect dialect = StunDialect.builder(StunDialect.RFC8489)
///         .codec(SessionTag.TYPE, new SessionTagCodec())
///         .build();
/// }
///
/// # Threading
///
/// A dialect is shared by every thread that decodes or encodes with it, so a codec is called concurrently and must be
/// safe for that; a stateless codec is.
///
/// @param <T> the attribute the codec decodes and encodes
/// @spec https://www.rfc-editor.org/rfc/rfc8489.html RFC 8489: Session Traversal Utilities for NAT (STUN)
public interface StunAttributeCodec<T extends StunAttribute.Custom> {
    /// Decodes one attribute value.
    ///
    /// The value is a view of the message's buffer, its position at the first byte of the value and its limit at the
    /// last, padding excluded. The codec may move its position and limit; it must not modify its contents. It may
    /// keep the view, as the attributes that carry raw bytes do: the message is then valid only as long as its
    /// buffer, and [StunMessage#copy()] decodes the copy it makes through the codec again.
    ///
    /// @implSpec An implementation reports a malformed value with a [StunFormatException], never with a runtime
    /// exception, since the bytes come from the network. The message then fails to decode when the type is
    /// comprehension-required, and keeps the value as a [StunAttribute.Unknown] when it is comprehension-optional.
    /// The returned attribute's [StunAttribute#type()] is `type`.
    ///
    /// @param type          the attribute type, the one the dialect holds this codec for
    /// @param value         the value, valid only as long as the message's buffer
    /// @param transactionId the transaction id of the message, which an address attribute may XOR its value with
    /// @return the attribute
    /// @throws StunFormatException if the value is malformed
    T decode(int type, ByteBuffer value, StunTransactionId transactionId) throws StunFormatException;

    /// {@return the length of the attribute's value, without padding, `0..65535`}
    ///
    /// @implSpec The length is the number of bytes [#encode(StunAttribute.Custom,ByteBuffer,StunTransactionId)]
    /// writes for the same attribute.
    ///
    /// @param attribute the attribute
    int encodedLength(T attribute);

    /// Writes the attribute's value, without padding, at the buffer's position, which advances past it.
    ///
    /// @implSpec An implementation writes exactly [#encodedLength(StunAttribute.Custom)] bytes and nothing beyond
    /// them; the buffer has room for them.
    ///
    /// @param attribute     the attribute
    /// @param destination   the buffer, positioned where the value starts
    /// @param transactionId the transaction id of the message, which an address attribute may XOR its value with
    void encode(T attribute, ByteBuffer destination, StunTransactionId transactionId);
}
