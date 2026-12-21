package com.github.auties00.parley.rtp.extension;

/// The value of a header extension element Parley does not define: a vendor element, an element of a deployment
/// without SDP whose ids are fixed by its own protocol, or one being researched.
///
/// An implementation is an immutable value, like the built-in extensions: [#uri()] names its extension, and
/// [#encodedLength()] and [#writeTo(java.nio.ByteBuffer)] write the element value that a send stream carries (through
/// [#encode()], as the value of a `PacketizedPayload` extension). On receive, the [HeaderExtensionCodec] registered
/// for its URI in a [HeaderExtensionRegistry] parses it on access, through
/// [HeaderExtensionMap#decode(com.github.auties00.parley.rtp.RtpPacket, java.net.URI)]; nothing parses it for a packet
/// no one asks about.
///
/// {@snippet lang = java :
/// record FrameCounter(int value) implements CustomHeaderExtension {
///     static final URI ID = URI.create("urn:example:frame-counter");
///
///     public URI uri() { return ID; }
///     public int encodedLength() { return 2; }
///     public void writeTo(ByteBuffer destination) { destination.putShort((short) value); }
/// }
/// }
///
/// @implSpec An implementation is immutable and writes exactly [#encodedLength()] bytes, `0..255`, from the
/// destination's position, advancing it, whatever the destination's byte order; it never names the URI of an
/// extension Parley defines ([HeaderExtensionUris]), whose values are the built-in records.
///
/// @spec https://www.rfc-editor.org/rfc/rfc8285.html RFC 8285: A General Mechanism for RTP Header Extensions
public non-sealed interface CustomHeaderExtension extends HeaderExtension {
}
