package com.github.auties00.parley.rtp.extension;

import com.github.auties00.parley.rtp.ExtensionLayout;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;

import java.net.URI;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.TreeMap;

/// The negotiated mapping between RTP header extension element ids and extension URIs (`a=extmap`), plus whether
/// the one-byte and two-byte element forms may be mixed in a stream (`a=extmap-allow-mixed`), and how the extension
/// block of the stream's packets is framed.
///
/// Instances are immutable; each `with` method returns a copy.
///
/// # Framing
///
/// The [ExtensionLayout] ([#withLayout(ExtensionLayout)], [ExtensionLayout#RFC8285] by default) says which profile
/// words are read as elements and which are written. A send stream whose map has a constant extension
/// ([#withConstantExtension(ByteBuffer)]) writes that block, byte for byte, as the header extension of every packet,
/// and none of its own elements: no MID, RID, transport-wide sequence number or send time, as a deployment that sends
/// a fixed block on every packet of a stream needs.
///
/// # Vocabulary
///
/// The extensions Parley defines are decoded into their records; a [HeaderExtensionRegistry]
/// ([#withRegistry(HeaderExtensionRegistry)]) adds codecs for others, which the map resolves by element id once,
/// when it is built, with the URI of every id, so [#decode(RtpPacket, int)] indexes arrays and
/// [#decode(RtpPacket, URI)] looks only the URI's id up.
///
/// # Roles
///
/// Three extensions take a role, written as each packet leaves rather than when it is built: the transport-wide
/// sequence number and the absolute send time, which the session stamps, and the element a send stream's
/// `SendTimeStamper` writes. Their URIs are [HeaderExtensionUris#TRANSPORT_WIDE_CC] and
/// [HeaderExtensionUris#ABS_SEND_TIME] unless [#withTransportSequenceUri(URI)] and [#withSendTimeUri(URI)] name others,
/// for a deployment that sends the same values under its own URIs; the stamper's has no default and is named by
/// [#withStampedUri(URI)]. A receive stream that recovers packets with FEC reads the elements of all three as zero, as
/// the sender protects them, since their values change after the repair data is computed.
///
/// @spec https://www.rfc-editor.org/rfc/rfc8285.html RFC 8285: A General Mechanism for RTP Header Extensions
public final class HeaderExtensionMap {
    private static final HeaderExtensionMap EMPTY = new HeaderExtensionMap(Map.of(), Map.of(), false,
            ExtensionLayout.RFC8285, null, HeaderExtensionRegistry.empty(), HeaderExtensionUris.TRANSPORT_WIDE_CC,
            HeaderExtensionUris.ABS_SEND_TIME, null);

    /// The longest constant extension: the 4-byte header and the most data words its length field counts.
    private static final int MAX_CONSTANT_EXTENSION = 4 + 4 * 0xFFFF;

    private final Map<Integer, URI> byId;
    private final Map<URI, Integer> byUri;
    private final boolean allowMixed;
    private final ExtensionLayout layout;
    /// The header extension every packet of a send stream carries, header included, or `null` for none.
    private final byte[] constantExtension;
    private final HeaderExtensionRegistry registry;
    /// The codec of each negotiated id the registry has one for, indexed by id, or `null` when none has.
    private final HeaderExtensionCodec<?>[] codecs;
    /// The URI of each negotiated id, indexed by id, `null` where none is; length 256.
    private final URI[] uris;
    private final URI transportSequenceUri;
    private final URI sendTimeUri;
    /// The URI of the element a send stream's stamper writes, or `null` for none.
    private final URI stampedUri;

    private HeaderExtensionMap(Map<Integer, URI> byId, Map<URI, Integer> byUri, boolean allowMixed,
                               ExtensionLayout layout, byte[] constantExtension, HeaderExtensionRegistry registry,
                               URI transportSequenceUri, URI sendTimeUri, URI stampedUri) {
        this.byId = byId;
        this.byUri = byUri;
        this.allowMixed = allowMixed;
        this.layout = layout;
        this.constantExtension = constantExtension;
        this.registry = registry;
        this.codecs = resolve(byId, registry);
        this.uris = new URI[256];
        byId.forEach((id, uri) -> uris[id] = uri);
        this.transportSequenceUri = transportSequenceUri;
        this.sendTimeUri = sendTimeUri;
        this.stampedUri = stampedUri;
    }

    /// {@return the codec of every id of `byId` that `registry` has one for, indexed by id, or `null` when it has
    /// none}
    private static HeaderExtensionCodec<?>[] resolve(Map<Integer, URI> byId, HeaderExtensionRegistry registry) {
        HeaderExtensionCodec<?>[] codecs = null;
        for (var entry : byId.entrySet()) {
            var codec = registry.lookup(entry.getValue());
            if (codec != null) {
                if (codecs == null) {
                    codecs = new HeaderExtensionCodec<?>[256];
                }
                codecs[entry.getKey()] = codec;
            }
        }
        return codecs;
    }

    /// {@return a map that negotiated no extension}
    public static HeaderExtensionMap empty() {
        return EMPTY;
    }

    /// Creates a map from negotiated ids, without `a=extmap-allow-mixed`, framed as RFC 8285 frames it.
    ///
    /// @param idToUri the element id, `1..255`, of each negotiated URI
    /// @return the map
    /// @throws IllegalArgumentException if an id is out of range or two ids name the same URI
    public static HeaderExtensionMap of(Map<Integer, URI> idToUri) {
        Objects.requireNonNull(idToUri, "idToUri cannot be null");
        var byId = new TreeMap<Integer, URI>();
        var byUri = new HashMap<URI, Integer>();
        for (var entry : idToUri.entrySet()) {
            var id = Objects.requireNonNull(entry.getKey(), "id cannot be null");
            var uri = Objects.requireNonNull(entry.getValue(), "uri cannot be null");
            if (id < 1 || id > 255) {
                throw new IllegalArgumentException("extension id must be in 1..255: " + id);
            }
            if (byUri.put(uri, id) != null) {
                throw new IllegalArgumentException("two ids map to " + uri);
            }
            byId.put(id, uri);
        }
        return new HeaderExtensionMap(Collections.unmodifiableMap(byId), Map.copyOf(byUri), false,
                ExtensionLayout.RFC8285, null, HeaderExtensionRegistry.empty(), HeaderExtensionUris.TRANSPORT_WIDE_CC,
                HeaderExtensionUris.ABS_SEND_TIME, null);
    }

    /// {@return a copy of this map with `a=extmap-allow-mixed` set as given}
    ///
    /// @param allowMixed whether one-byte and two-byte elements may be mixed
    public HeaderExtensionMap withAllowMixed(boolean allowMixed) {
        return allowMixed == this.allowMixed ? this : new HeaderExtensionMap(byId, byUri, allowMixed, layout,
                constantExtension, registry, transportSequenceUri, sendTimeUri, stampedUri);
    }

    /// {@return a copy of this map whose packets are framed by `layout`}
    ///
    /// @param layout the framing of the header extension
    public HeaderExtensionMap withLayout(ExtensionLayout layout) {
        Objects.requireNonNull(layout, "layout cannot be null");
        return layout.equals(this.layout) ? this : new HeaderExtensionMap(byId, byUri, allowMixed, layout,
                constantExtension, registry, transportSequenceUri, sendTimeUri, stampedUri);
    }

    /// Returns a copy of this map whose send streams write `extension` as the header extension of every packet, in
    /// place of their own elements.
    ///
    /// The bytes are the whole block, its "defined by profile" word and length included, as the packet carries them
    /// after its CSRCs; they are copied, and the buffer is left unchanged. A receive stream ignores the block, and reads
    /// what arrives as the [layout][#layout()] frames it.
    ///
    /// @param extension the block between position and limit: a 4-byte header whose length field counts the 32-bit
    ///                  words that follow it, then those words
    /// @return the copy
    /// @throws IllegalArgumentException if the block is shorter than its header, its length is not a whole number of
    ///                                  words, or its length field does not count the words that follow
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html#section-5.3.1 RFC 3550 section 5.3.1: RTP Header Extension
    public HeaderExtensionMap withConstantExtension(ByteBuffer extension) {
        Objects.requireNonNull(extension, "extension cannot be null");
        var length = extension.remaining();
        if (length < 4 || length % 4 != 0 || length > MAX_CONSTANT_EXTENSION) {
            throw new IllegalArgumentException("a header extension is a 4-byte header and whole words: " + length);
        }
        var bytes = new byte[length];
        extension.get(extension.position(), bytes);
        var words = (bytes[2] & 0xFF) << 8 | bytes[3] & 0xFF;
        if (words != length / 4 - 1) {
            throw new IllegalArgumentException("the length field counts " + words + " words, the block holds "
                    + (length / 4 - 1));
        }
        return new HeaderExtensionMap(byId, byUri, allowMixed, layout, bytes, registry, transportSequenceUri,
                sendTimeUri, stampedUri);
    }

    /// {@return a copy of this map whose send streams write their own elements, without a constant extension}
    public HeaderExtensionMap withoutConstantExtension() {
        return constantExtension == null ? this : new HeaderExtensionMap(byId, byUri, allowMixed, layout, null,
                registry, transportSequenceUri, sendTimeUri, stampedUri);
    }

    /// {@return a copy of this map that decodes the extensions `registry` has codecs for}
    ///
    /// @param registry the codecs of the extensions Parley does not define
    public HeaderExtensionMap withRegistry(HeaderExtensionRegistry registry) {
        Objects.requireNonNull(registry, "registry cannot be null");
        return registry.equals(this.registry) ? this : new HeaderExtensionMap(byId, byUri, allowMixed, layout,
                constantExtension, registry, transportSequenceUri, sendTimeUri, stampedUri);
    }

    /// {@return a copy of this map whose element of `uri` carries the transport-wide sequence number, a 16-bit value
    /// a send stream reserves and the session stamps at send time, and a receiving session reads for congestion
    /// feedback}
    ///
    /// @param uri the URI, [HeaderExtensionUris#TRANSPORT_WIDE_CC] by default; it must not be the MID's or a RID's
    /// @throws IllegalArgumentException if `uri` has another role or identifies a stream
    public HeaderExtensionMap withTransportSequenceUri(URI uri) {
        Objects.requireNonNull(uri, "uri cannot be null");
        if (uri.equals(sendTimeUri) || uri.equals(stampedUri)) {
            throw new IllegalArgumentException("another role is carried under " + uri);
        }
        checkNotIdentifier(uri);
        return new HeaderExtensionMap(byId, byUri, allowMixed, layout, constantExtension, registry, uri,
                sendTimeUri, stampedUri);
    }

    /// {@return a copy of this map whose element of `uri` carries the absolute send time, a 24-bit 6.18 fixed-point
    /// value of seconds a send stream reserves and the session stamps at send time, and a receiving session reads for
    /// congestion feedback}
    ///
    /// @param uri the URI, [HeaderExtensionUris#ABS_SEND_TIME] by default; it must not be the MID's or a RID's
    /// @throws IllegalArgumentException if `uri` has another role or identifies a stream
    public HeaderExtensionMap withSendTimeUri(URI uri) {
        Objects.requireNonNull(uri, "uri cannot be null");
        if (uri.equals(transportSequenceUri) || uri.equals(stampedUri)) {
            throw new IllegalArgumentException("another role is carried under " + uri);
        }
        checkNotIdentifier(uri);
        return new HeaderExtensionMap(byId, byUri, allowMixed, layout, constantExtension, registry,
                transportSequenceUri, uri, stampedUri);
    }

    /// {@return a copy of this map whose element of `uri` a send stream's `SendTimeStamper` writes as each packet
    /// leaves, and a receive stream that recovers packets with FEC reads as zero}
    ///
    /// @param uri the URI; it must not be the MID's, a RID's, or have another role
    /// @throws IllegalArgumentException if `uri` has another role or identifies a stream
    public HeaderExtensionMap withStampedUri(URI uri) {
        Objects.requireNonNull(uri, "uri cannot be null");
        if (uri.equals(transportSequenceUri) || uri.equals(sendTimeUri)) {
            throw new IllegalArgumentException("another role is carried under " + uri);
        }
        checkNotIdentifier(uri);
        return new HeaderExtensionMap(byId, byUri, allowMixed, layout, constantExtension, registry,
                transportSequenceUri, sendTimeUri, uri);
    }

    /// Refuses a role for a URI that identifies a stream, whose element the session writes itself.
    private static void checkNotIdentifier(URI uri) {
        if (uri.equals(HeaderExtensionUris.MID) || uri.equals(HeaderExtensionUris.RTP_STREAM_ID)
                || uri.equals(HeaderExtensionUris.REPAIRED_RTP_STREAM_ID)) {
            throw new IllegalArgumentException("the session writes " + uri + " itself");
        }
    }

    /// {@return the id negotiated for a URI}
    ///
    /// @param uri the extension URI
    public OptionalInt idOf(URI uri) {
        Objects.requireNonNull(uri, "uri cannot be null");
        var id = byUri.get(uri);
        return id == null ? OptionalInt.empty() : OptionalInt.of(id);
    }

    /// {@return the URI negotiated for an id}
    ///
    /// @param id the element id
    public Optional<URI> uriOf(int id) {
        return Optional.ofNullable(id < 0 || id > 255 ? null : uris[id]);
    }

    /// {@return whether a URI was negotiated}
    ///
    /// @param uri the extension URI
    public boolean contains(URI uri) {
        return byUri.containsKey(Objects.requireNonNull(uri, "uri cannot be null"));
    }

    /// {@return whether one-byte and two-byte elements may be mixed, `a=extmap-allow-mixed`}
    public boolean allowMixed() {
        return allowMixed;
    }

    /// {@return the framing of the header extension of the stream's packets}
    public ExtensionLayout layout() {
        return layout;
    }

    /// {@return a read-only copy of the header extension a send stream writes on every packet, header included;
    /// empty when the stream writes its own elements}
    public Optional<ByteBuffer> constantExtension() {
        return constantExtension == null ? Optional.empty()
                : Optional.of(ByteBuffer.wrap(constantExtension.clone()).asReadOnlyBuffer());
    }

    /// {@return the codecs of the extensions Parley does not define}
    public HeaderExtensionRegistry registry() {
        return registry;
    }

    /// {@return the URI whose element carries the transport-wide sequence number}
    public URI transportSequenceUri() {
        return transportSequenceUri;
    }

    /// {@return the URI whose element carries the absolute send time}
    public URI sendTimeUri() {
        return sendTimeUri;
    }

    /// {@return the URI whose element a send stream's stamper writes; empty when none is named}
    public Optional<URI> stampedUri() {
        return Optional.ofNullable(stampedUri);
    }

    /// {@return the unmodifiable id to URI mapping, ordered by id}
    public Map<Integer, URI> entries() {
        return byId;
    }

    /// {@return the raw value of the element a packet carries for a URI, a read-only slice of the packet}
    ///
    /// @param packet the packet
    /// @param uri    the extension URI
    public Optional<ByteBuffer> find(RtpPacket packet, URI uri) {
        Objects.requireNonNull(packet, "packet cannot be null");
        var id = byUri.get(Objects.requireNonNull(uri, "uri cannot be null"));
        return id == null ? Optional.empty() : packet.extension(id);
    }

    /// Decodes the value of the element a packet carries for a URI: into the record of an extension Parley defines,
    /// or through the codec the [registry][#registry()] holds for it.
    ///
    /// The value is parsed now, on this call, and not before: receiving a packet parses none of its elements.
    ///
    /// @param packet the packet, parsed with this map's [layout][#layout()]
    /// @param uri    the extension URI
    /// @return the value, or empty when the URI was not negotiated, the packet has no such element, neither Parley
    ///         nor the registry can parse it (the dependency descriptor, which needs its template structure, is read
    ///         with [DependencyDescriptor#parse(ByteBuffer, DependencyDescriptor.TemplateStructure)]), or the
    ///         registry's codec declined it
    /// @throws RtpFormatException if the value is malformed for its extension, or the registry's codec failed on it
    public Optional<HeaderExtension> decode(RtpPacket packet, URI uri) throws RtpFormatException {
        Objects.requireNonNull(packet, "packet cannot be null");
        var id = byUri.get(Objects.requireNonNull(uri, "uri cannot be null"));
        return id == null ? Optional.empty() : decode(packet, id, uri);
    }

    /// Decodes the value of the element of an id a packet carries, as [#decode(RtpPacket, URI)] does for the URI
    /// negotiated for the id.
    ///
    /// @param packet the packet, parsed with this map's [layout][#layout()]
    /// @param id     the element id, `1..255`
    /// @return the value, or empty when no URI was negotiated for the id, the packet has no such element, or neither
    ///         Parley nor the registry can parse it
    /// @throws RtpFormatException if the value is malformed for its extension
    public Optional<HeaderExtension> decode(RtpPacket packet, int id) throws RtpFormatException {
        Objects.requireNonNull(packet, "packet cannot be null");
        var uri = id < 0 || id > 255 ? null : uris[id];
        return uri == null ? Optional.empty() : decode(packet, id, uri);
    }

    private Optional<HeaderExtension> decode(RtpPacket packet, int id, URI uri) throws RtpFormatException {
        var range = packet.extensionRange(id);
        if (range < 0) {
            return Optional.empty();
        }
        var offset = (int) (range >>> 32);
        var length = (int) range;
        var codec = codecs == null ? null : codecs[id];
        if (codec != null) {
            try {
                return Optional.ofNullable(codec.parse(packet.backingBuffer(), offset, length));
            } catch (RtpFormatException exception) {
                throw exception;
            } catch (RuntimeException exception) {
                throw new RtpFormatException("the codec of " + uri + " failed", exception);
            }
        }
        return HeaderExtension.parse(uri, packet.backingBuffer().slice(offset, length));
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof HeaderExtensionMap that && byId.equals(that.byId) && allowMixed == that.allowMixed
                && layout.equals(that.layout) && Arrays.equals(constantExtension, that.constantExtension)
                && registry.equals(that.registry) && transportSequenceUri.equals(that.transportSequenceUri)
                && sendTimeUri.equals(that.sendTimeUri) && Objects.equals(stampedUri, that.stampedUri);
    }

    @Override
    public int hashCode() {
        return Objects.hash(byId, allowMixed, layout, Arrays.hashCode(constantExtension), registry,
                transportSequenceUri, sendTimeUri, stampedUri);
    }

    @Override
    public String toString() {
        return "HeaderExtensionMap" + byId + (allowMixed ? "[allow-mixed]" : "")
                + (layout.equals(ExtensionLayout.RFC8285) ? "" : "[" + layout + "]")
                + (constantExtension == null ? "" : "[constant " + constantExtension.length + "B]");
    }
}
