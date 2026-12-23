package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.payload.GenericFormat;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.PayloadFormatRegistry;
import com.github.auties00.parley.rtp.RtpPacket;

import java.net.URI;
import java.nio.ByteBuffer;
import java.util.AbstractMap;
import java.util.AbstractSet;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/// Resolves what an SFU forwarder needs of each packet it forwards on one send layer: the negotiated codec entry the
/// packet maps to, whether a decoder can start on it, and its header extension values by URI, limited to those the
/// section negotiated and the send stream does not write itself.
///
/// The codec entry, its payload format and the extension id table are worked out once per source codec, payload
/// type and source extension map and reused while the following packets repeat them, which they almost always do;
/// the extension values go into one map the resolver reuses, so a packet allocates only the slices of its values.
/// Not thread-safe: the forwarder calls it under its own lock.
final class ForwardedPacketResolver {
    /// The header extensions that describe the RTP stream that carries them, never copied from a forwarded packet:
    /// those a send stream writes itself, and the video layers allocation, whose stream index and layers name the
    /// publisher's simulcast streams rather than the one stream the sender forwards.
    static final Set<URI> STREAM_OWNED_EXTENSIONS = Set.of(CodecCatalog.MID, CodecCatalog.RTP_STREAM_ID,
            CodecCatalog.REPAIRED_RTP_STREAM_ID, CodecCatalog.TRANSPORT_WIDE_CC, CodecCatalog.ABS_SEND_TIME,
            CodecCatalog.VIDEO_LAYERS_ALLOCATION);

    /// The negotiated codecs of the section, in order, followed by its telephone-event entries.
    private final List<Negotiated.CodecEntry> codecs;
    /// The media kind of the section.
    private final MediaKind kind;
    /// The payload formats that take precedence over the built-in ones.
    private final PayloadFormatRegistry formats;
    /// The negotiated extension ids of the section.
    private final Map<Integer, URI> negotiated;
    /// The source codec of the last resolution by source codec, compared by identity, or `null` before the first.
    private Codec lastCodec;
    /// The entry of [#lastCodec], or `null` when the section did not negotiate it.
    private Negotiated.CodecEntry codecEntry;
    /// The payload type of the last resolution by payload type, or `-1` before the first.
    private int lastPayloadType = -1;
    /// The entry of [#lastPayloadType], or `null` when the section did not negotiate it.
    private Negotiated.CodecEntry payloadTypeEntry;
    /// The entry whose payload format [#lastFormat] is, or `null`.
    private Negotiated.CodecEntry formatEntry;
    /// The payload format of [#formatEntry], or `null` when it has none or its payload cannot tell a key frame.
    private PayloadFormat lastFormat;
    /// The source extension map [#uris] was built from, compared by identity.
    private Map<Integer, URI> uriSource;
    /// The URI each extension id `1..255` of [#uriSource] keeps, `null` for one that is dropped.
    private final URI[] uris = new URI[256];
    /// The extension values of the last packet, reused.
    private final ExtensionValues values = new ExtensionValues();

    /// Creates the resolver of a section.
    ///
    /// The telephone-event entries are mapped like the media codecs, so an RFC 4733 event a publisher sent reaches
    /// a subscriber whose section negotiated telephone-event at the same clock rate.
    ///
    /// @param codecs          the negotiated codecs, in order
    /// @param telephoneEvents the negotiated telephone-event entries
    /// @param kind            the media kind
    /// @param negotiated      the negotiated extension ids
    /// @spec https://www.rfc-editor.org/rfc/rfc4733.html RFC 4733: RTP Payload for DTMF Digits, Telephony Tones, and Telephony Signals
    ForwardedPacketResolver(List<Negotiated.CodecEntry> codecs, List<Negotiated.CodecEntry> telephoneEvents,
                            MediaKind kind, Map<Integer, URI> negotiated) {
        this(codecs, telephoneEvents, kind, negotiated, PayloadFormatRegistry.empty());
    }

    /// Creates the resolver of a section whose codecs resolve their payload formats through `formats` first.
    ///
    /// @param codecs          the negotiated codecs, in order
    /// @param telephoneEvents the negotiated telephone-event entries
    /// @param kind            the media kind
    /// @param negotiated      the negotiated extension ids
    /// @param formats         the payload formats that take precedence over the built-in ones
    ForwardedPacketResolver(List<Negotiated.CodecEntry> codecs, List<Negotiated.CodecEntry> telephoneEvents,
                            MediaKind kind, Map<Integer, URI> negotiated, PayloadFormatRegistry formats) {
        this.formats = Objects.requireNonNull(formats);
        var entries = new ArrayList<Negotiated.CodecEntry>(codecs.size() + telephoneEvents.size());
        entries.addAll(codecs);
        entries.addAll(telephoneEvents);
        this.codecs = List.copyOf(entries);
        this.kind = Objects.requireNonNull(kind);
        this.negotiated = Map.copyOf(negotiated);
    }

    /// {@return the negotiated entry of a forwarded packet: the one matching the publisher's codec, or the one of a
    /// payload type already in the section's numbering; an empty optional for a codec or payload type the section
    /// did not negotiate, and for a payload type the publisher did not negotiate}
    Optional<Negotiated.CodecEntry> entryOf(FrameSink.PayloadType source, int payloadType) {
        return switch (source) {
            case FrameSink.PayloadType.Received(var codec) -> {
                if (codec != lastCodec) {
                    lastCodec = codec;
                    codecEntry = null;
                    for (var entry : codecs) {
                        if (CodecCatalog.matches(entry.codec(), codec)) {
                            codecEntry = entry;
                            break;
                        }
                    }
                }
                yield Optional.ofNullable(codecEntry);
            }
            case FrameSink.PayloadType.SenderNumbering _ -> {
                // a lookup by payload type keeps the publisher codec's cached entry, so a packet written in the
                // sender's numbering does not make the next received one rescan
                if (payloadType != lastPayloadType) {
                    lastPayloadType = payloadType;
                    payloadTypeEntry = null;
                    for (var entry : codecs) {
                        if (entry.payloadType() == payloadType) {
                            payloadTypeEntry = entry;
                            break;
                        }
                    }
                }
                yield Optional.ofNullable(payloadTypeEntry);
            }
            case FrameSink.PayloadType.Unnegotiated _ -> Optional.empty();
        };
    }

    /// {@return whether a decoder can start on the packet: always for audio, and for video at the first packet of a key
    /// frame or when the codec's payload format is unknown or cannot tell a key frame, as the opaque [GenericFormat]
    /// cannot}
    boolean isSwitchPoint(Negotiated.CodecEntry entry, RtpPacket packet) {
        if (kind != MediaKind.VIDEO) {
            return true;
        }
        if (entry != formatEntry) {
            formatEntry = entry;
            try {
                var format = PayloadFormat.of(entry.codec(), formats);
                lastFormat = format.signalsKeyFrames() ? format : null;
            } catch (IllegalArgumentException exception) {
                lastFormat = null;
            }
        }
        return lastFormat == null || lastFormat.startsKeyFrame(packet.payload());
    }

    /// {@return the packet's header extension values by URI, limited to those the section negotiated and the stream
    /// does not write itself}
    ///
    /// The map is the resolver's own and holds the values until the next call; the caller may add to it.
    ///
    /// @param source the extension ids the packet was received with, or an empty optional for the section's own
    Map<URI, ByteBuffer> extensionsOf(RtpPacket packet, Optional<Map<Integer, URI>> source) {
        values.clear();
        var count = packet.extensionCount();
        if (count == 0) {
            return values;
        }
        var map = source.orElse(negotiated);
        if (map != uriSource) {
            uriSource = map;
            Arrays.fill(uris, null);
            var kept = negotiated.values();
            map.forEach((id, uri) -> {
                if (id > 0 && id < uris.length && !STREAM_OWNED_EXTENSIONS.contains(uri) && kept.contains(uri)) {
                    uris[id] = uri;
                }
            });
        }
        for (var index = 0; index < count; index++) {
            var id = packet.extensionId(index);
            var uri = id > 0 && id < uris.length ? uris[id] : null;
            if (uri != null && !values.containsKey(uri)) {
                values.put(uri, packet.extensionValue(index));
            }
        }
        return values;
    }

    /// A small map of extension values that keeps its arrays and entries across packets.
    private static final class ExtensionValues extends AbstractMap<URI, ByteBuffer> {
        /// The keys, in insertion order.
        private URI[] keys = new URI[8];
        /// The values, in insertion order.
        private ByteBuffer[] buffers = new ByteBuffer[8];
        /// The reused entries.
        private Slot[] slots = new Slot[8];
        /// The number of entries.
        private int size;
        /// The entry view.
        private final Set<Map.Entry<URI, ByteBuffer>> entries = new AbstractSet<>() {
            @Override
            public Iterator<Map.Entry<URI, ByteBuffer>> iterator() {
                return new Iterator<>() {
                    private int next;

                    @Override
                    public boolean hasNext() {
                        return next < size;
                    }

                    @Override
                    public Map.Entry<URI, ByteBuffer> next() {
                        if (next >= size) {
                            throw new NoSuchElementException();
                        }
                        var slot = slots[next];
                        if (slot == null) {
                            slot = new Slot();
                            slots[next] = slot;
                        }
                        slot.index = next++;
                        return slot;
                    }
                };
            }

            @Override
            public int size() {
                return size;
            }
        };

        /// One entry, reading the arrays at its index.
        private final class Slot implements Map.Entry<URI, ByteBuffer> {
            /// The index of the entry.
            private int index;

            @Override
            public URI getKey() {
                return keys[index];
            }

            @Override
            public ByteBuffer getValue() {
                return buffers[index];
            }

            @Override
            public ByteBuffer setValue(ByteBuffer value) {
                var old = buffers[index];
                buffers[index] = Objects.requireNonNull(value);
                return old;
            }
        }

        @Override
        public Set<Map.Entry<URI, ByteBuffer>> entrySet() {
            return entries;
        }

        @Override
        public int size() {
            return size;
        }

        @Override
        public boolean containsKey(Object key) {
            return indexOf(key) >= 0;
        }

        @Override
        public ByteBuffer get(Object key) {
            var index = indexOf(key);
            return index < 0 ? null : buffers[index];
        }

        @Override
        public ByteBuffer put(URI key, ByteBuffer value) {
            Objects.requireNonNull(key);
            Objects.requireNonNull(value);
            var index = indexOf(key);
            if (index >= 0) {
                var old = buffers[index];
                buffers[index] = value;
                return old;
            }
            if (size == keys.length) {
                keys = Arrays.copyOf(keys, size * 2);
                buffers = Arrays.copyOf(buffers, size * 2);
                slots = Arrays.copyOf(slots, size * 2);
            }
            keys[size] = key;
            buffers[size++] = value;
            return null;
        }

        @Override
        public void clear() {
            Arrays.fill(keys, 0, size, null);
            Arrays.fill(buffers, 0, size, null);
            size = 0;
        }

        /// {@return the index of `key`, or `-1`}
        private int indexOf(Object key) {
            for (var index = 0; index < size; index++) {
                if (keys[index].equals(key)) {
                    return index;
                }
            }
            return -1;
        }
    }
}
