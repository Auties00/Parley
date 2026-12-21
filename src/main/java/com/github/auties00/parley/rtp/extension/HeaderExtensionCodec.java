package com.github.auties00.parley.rtp.extension;

import com.github.auties00.parley.rtp.RtpFormatException;

import java.net.URI;
import java.nio.ByteBuffer;

/// Parses the value of one header extension Parley does not define into its typed [CustomHeaderExtension].
///
/// A codec is registered in a [HeaderExtensionRegistry] under its [#uri()]; a [HeaderExtensionMap] given the registry
/// resolves the codec of every negotiated id once, when the map is built, so decoding an element is an array index by
/// its id. Parsing is lazy: Parley calls [#parse(ByteBuffer, int, int)] only when the application asks for the value
/// ([HeaderExtensionMap#decode(com.github.auties00.parley.rtp.RtpPacket, URI)]), never for every packet it receives.
///
/// @implSpec [#uri()] returns the same URI on every call. [#parse(ByteBuffer, int, int)] reads the value with absolute
/// gets between `offset` and `offset + length`, never moves the buffer's position or limit, never writes to it and
/// keeps no reference to it after returning, since the buffer is the received packet's and is shared; it is safe to
/// call from several threads at once.
///
/// @param <T> the type of the values it parses
/// @spec https://www.rfc-editor.org/rfc/rfc8285.html RFC 8285: A General Mechanism for RTP Header Extensions
public interface HeaderExtensionCodec<T extends CustomHeaderExtension> {
    /// {@return the URI of the extension whose values the codec parses}
    URI uri();

    /// Parses an element value in place.
    ///
    /// The value comes from the peer, so its length may be anything the element form carries: a codec checks it
    /// before reading. [HeaderExtensionMap#decode(com.github.auties00.parley.rtp.RtpPacket, URI)] reports any other
    /// exception the codec throws as an [RtpFormatException] whose cause it is.
    ///
    /// @param buffer the buffer holding the received packet, read-only; its position and limit are unspecified
    /// @param offset the absolute index of the first byte of the value
    /// @param length the length of the value, `0..255`
    /// @return the value, or `null` to decline it, which decoding reports as no value
    /// @throws RtpFormatException if the value is malformed for its extension
    T parse(ByteBuffer buffer, int offset, int length) throws RtpFormatException;
}
