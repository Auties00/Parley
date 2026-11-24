package com.github.auties00.parley.rtp.extension;

import com.github.auties00.parley.rtp.RtpFormatException;

import java.nio.BufferOverflowException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

/// Shared checks of the header extension codecs.
///
/// @spec https://www.rfc-editor.org/rfc/rfc8285.html RFC 8285: A General Mechanism for RTP Header Extensions
/// @spec https://www.rfc-editor.org/rfc/rfc8843.html RFC 8843: Negotiating Media Multiplexing Using the Session Description Protocol (SDP)
/// @spec https://www.rfc-editor.org/rfc/rfc8851.html RFC 8851: RTP Payload Format Restrictions
final class ExtensionCodec {
    private ExtensionCodec() {
        throw new AssertionError("ExtensionCodec cannot be instantiated");
    }

    /// Fails with an [RtpFormatException] when `value` has fewer than `length` remaining bytes.
    static void require(ByteBuffer value, int length, String name) throws RtpFormatException {
        if (value.remaining() < length) {
            throw new RtpFormatException(name + " value shorter than " + length + " bytes: " + value.remaining());
        }
    }

    /// Fails with a [BufferOverflowException] when `destination` cannot take `length` more bytes.
    static void checkRoom(ByteBuffer destination, int length) {
        if (destination.remaining() < length) {
            throw new BufferOverflowException();
        }
    }

    /// Reads an unsigned 16-bit network-order value at the position and advances it by two, whatever the buffer's
    /// byte order.
    static int getUnsignedShort(ByteBuffer value) {
        return (value.get() & 0xFF) << 8 | value.get() & 0xFF;
    }

    /// Reads an unsigned 16-bit network-order value at `index` without moving the position, whatever the buffer's
    /// byte order.
    static int getUnsignedShort(ByteBuffer value, int index) {
        return (value.get(index) & 0xFF) << 8 | value.get(index + 1) & 0xFF;
    }

    /// Reads a 64-bit network-order value at the position and advances it by eight, whatever the buffer's byte
    /// order.
    static long getLong(ByteBuffer value) {
        var result = 0L;
        for (var i = 0; i < Long.BYTES; i++) {
            result = result << 8 | value.get() & 0xFF;
        }
        return result;
    }

    /// Writes the low 16 bits of `value` in network order at the position and advances it by two, whatever the
    /// buffer's byte order.
    static void putShort(ByteBuffer destination, int value) {
        destination.put((byte) (value >>> 8)).put((byte) value);
    }

    /// Writes the low 16 bits of `value` in network order at `index` without moving the position, whatever the
    /// buffer's byte order.
    static void putShort(ByteBuffer destination, int index, int value) {
        destination.put(index, (byte) (value >>> 8)).put(index + 1, (byte) value);
    }

    /// Writes `value` in network order at the position and advances it by eight, whatever the buffer's byte order.
    static void putLong(ByteBuffer destination, long value) {
        for (var shift = 56; shift >= 0; shift -= 8) {
            destination.put((byte) (value >>> shift));
        }
    }

    /// Reads an SDES-style identifier: the remaining bytes as UTF-8 with trailing zero bytes removed, refusing one
    /// that is empty, longer than 255 bytes (read or re-encoded: malformed UTF-8 decodes to longer replacements) or
    /// outside `grammar`, so that every value it returns is one the record's constructor accepts.
    static String readIdentifier(ByteBuffer value, String name, IdentifierGrammar grammar) throws RtpFormatException {
        var bytes = new byte[value.remaining()];
        value.get(bytes);
        var length = bytes.length;
        while (length > 0 && bytes[length - 1] == 0) {
            length--;
        }
        if (length == 0) {
            throw new RtpFormatException(name + " is empty");
        }
        var text = new String(bytes, 0, length, StandardCharsets.UTF_8);
        var encoded = text.getBytes(StandardCharsets.UTF_8).length;
        if (length > 255 || encoded > 255) {
            throw new RtpFormatException(name + " longer than 255 UTF-8 bytes: " + Math.max(length, encoded));
        }
        if (!grammar.accepts(text)) {
            throw new RtpFormatException("malformed " + name + ": " + grammar.description());
        }
        return text;
    }

    /// Validates an SDES-style identifier: 1..255 UTF-8 bytes within `grammar`, which also guarantees that the bytes
    /// read back, through [#readIdentifier(ByteBuffer, String, IdentifierGrammar)], as the same identifier.
    static byte[] identifierBytes(String value, String name, IdentifierGrammar grammar) {
        if (!grammar.accepts(value)) {
            throw new IllegalArgumentException("malformed " + name + ": " + grammar.description());
        }
        var bytes = value.getBytes(StandardCharsets.UTF_8);
        if (bytes.length == 0 || bytes.length > 255) {
            throw new IllegalArgumentException(name + " must be 1..255 UTF-8 bytes: " + bytes.length);
        }
        return bytes;
    }

    /// The grammar an identifier element holds.
    enum IdentifierGrammar {
        /// An RFC 8843 identification-tag as Parley's SDP reads it: a token without whitespace or control characters,
        /// of well-formed UTF-16 (an unpaired surrogate has no UTF-8 encoding).
        MID("a token without whitespace, control characters or unpaired surrogates") {
            @Override
            boolean accepts(String value) {
                if (value.isEmpty()) {
                    return false;
                }
                for (var i = 0; i < value.length(); i++) {
                    var c = value.charAt(i);
                    if (Character.isWhitespace(c) || Character.isISOControl(c) || Character.isSpaceChar(c)) {
                        return false;
                    }
                    if (Character.isHighSurrogate(c)) {
                        if (i + 1 == value.length() || !Character.isLowSurrogate(value.charAt(i + 1))) {
                            return false;
                        }
                        i++;
                    } else if (Character.isLowSurrogate(c)) {
                        return false;
                    }
                }
                return true;
            }
        },

        /// An RFC 8851 `rid-id`: ASCII letters, digits, `-` and `_`.
        RID("ASCII letters, digits, '-' and '_'") {
            @Override
            boolean accepts(String value) {
                if (value.isEmpty()) {
                    return false;
                }
                for (var i = 0; i < value.length(); i++) {
                    var c = value.charAt(i);
                    var valid = c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-'
                            || c == '_';
                    if (!valid) {
                        return false;
                    }
                }
                return true;
            }
        };

        /// The grammar in words, for an error message.
        private final String description;

        IdentifierGrammar(String description) {
            this.description = description;
        }

        /// {@return whether `value` is a non-empty identifier of this grammar}
        abstract boolean accepts(String value);

        /// {@return the grammar in words}
        String description() {
            return description;
        }
    }
}
