package com.github.auties00.parley.rtp.extension;

import com.github.auties00.parley.rtp.RtpFormatException;

import java.net.URI;
import java.nio.ByteBuffer;

/// The media identification (`a=mid`) of the m-section a packet belongs to, which routes it to its receiver in a BUNDLE group.
///
/// The value is the identifier's UTF-8 bytes, without terminator; trailing zero bytes some senders pad it with are
/// removed when parsing.
///
/// @param value the identifier, an RFC 8843 identification-tag: a token without whitespace, control characters or
///     unpaired surrogates; 1 to 255 UTF-8 bytes (at most 16 in the one-byte element form)
/// @spec https://www.rfc-editor.org/rfc/rfc8843.html RFC 8843: Negotiating Media Multiplexing Using the Session
///     Description Protocol (SDP)
public record Mid(String value) implements HeaderExtension {
    /// Validates the identifier, so that the bytes written read back as the same identifier.
    ///
    /// @throws IllegalArgumentException if the identifier is empty, longer than 255 UTF-8 bytes or not an RFC 8843
    ///     identification-tag: a token without whitespace, control characters or unpaired surrogates
    public Mid {
        ExtensionCodec.identifierBytes(java.util.Objects.requireNonNull(value, "value cannot be null"), "mid",
                ExtensionCodec.IdentifierGrammar.MID);
    }

    /// Parses an element value.
    ///
    /// @param value the element value between position and limit; the position is advanced to the limit
    /// @return the identifier
    /// @throws RtpFormatException if the value is empty or only zero bytes, longer than 255 bytes, or not an RFC 8843
    ///     identification-tag: a token without whitespace, control characters or unpaired surrogates
    public static Mid parse(ByteBuffer value) throws RtpFormatException {
        return new Mid(ExtensionCodec.readIdentifier(value, "mid", ExtensionCodec.IdentifierGrammar.MID));
    }

    @Override
    public URI uri() {
        return HeaderExtensionUris.MID;
    }

    @Override
    public int encodedLength() {
        return ExtensionCodec.identifierBytes(value, "mid", ExtensionCodec.IdentifierGrammar.MID).length;
    }

    @Override
    public void writeTo(ByteBuffer destination) {
        var bytes = ExtensionCodec.identifierBytes(value, "mid", ExtensionCodec.IdentifierGrammar.MID);
        ExtensionCodec.checkRoom(destination, bytes.length);
        destination.put(bytes);
    }
}
