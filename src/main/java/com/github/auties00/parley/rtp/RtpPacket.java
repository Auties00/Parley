package com.github.auties00.parley.rtp;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;

/// A read-only view of one RTP packet over the buffer that holds it.
///
/// ```text
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |V=2|P|X|  CC   |M|     PT      |       sequence number         |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                           timestamp                           |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |           synchronization source (SSRC) identifier            |
/// +=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+
/// |            contributing source (CSRC) identifiers             |
/// |                             ....                              |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |   defined by profile          |           length              |
/// |                       header extension                        |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                     payload ...   | padding ...   | pad count |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
///
/// [#parse(ByteBuffer)] validates the whole layout once and indexes the header extension elements, so every accessor
/// is a constant-time read of the underlying bytes. Nothing is copied: [#payload()], [#extension(int)] and
/// [#buffer()] are read-only slices of the parsed buffer.
///
/// Header extensions are read in both RFC 8285 forms: one-byte elements (profile `0xBEDE`, ids `1..14`) and
/// two-byte elements (profile `0x100X`, ids `1..255`), so a session that negotiated `a=extmap-allow-mixed` can
/// receive either form packet by packet. A header extension of any other profile is kept as opaque data
/// ([#extensionData()]) without elements, unless the [ExtensionLayout] the packet is parsed with names that profile
/// as an alias of one of the forms ([#parse(ByteBuffer, ExtensionLayout)]).
///
/// # Ownership
///
/// The view is valid only as long as the bytes it was parsed from do not change. A packet handed to a receiver
/// callback is backed by the transport's receive buffer and is valid only during that callback; call [#copy()] to
/// keep it. Instances are immutable and safe to share between threads as long as the bytes do not change.
///
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
/// @spec https://www.rfc-editor.org/rfc/rfc8285.html RFC 8285: A General Mechanism for RTP Header Extensions
public final class RtpPacket {
    /// The size of the fixed header, without CSRCs or extension.
    public static final int FIXED_HEADER_LENGTH = 12;

    /// The "defined by profile" value of a header extension made of one-byte elements.
    public static final int ONE_BYTE_PROFILE = 0xBEDE;

    /// The "defined by profile" value of a header extension made of two-byte elements, with the four "appbits" zero.
    public static final int TWO_BYTE_PROFILE = 0x1000;

    private static final int[] NO_ELEMENTS = new int[0];

    /// The parsed bytes; index `start` is the first byte of the packet.
    private final ByteBuffer source;
    private final int start;
    private final int end;
    private final int csrcCount;
    private final int extensionProfile;
    /// Absolute index of the first byte of the extension data (after the 4-byte extension header), or `-1`.
    private final int extensionDataStart;
    private final int extensionDataEnd;
    private final int payloadStart;
    private final int payloadEnd;
    /// Element triples `id, absolute value offset, length`, in packet order.
    private final int[] elements;
    /// Whether the view is the only holder of bytes nothing changes, so [#copy()] returns it.
    private final boolean owned;
    /// The element form of the header extension: [#FORM_NONE] for no extension or an opaque one, [#FORM_ONE_BYTE] or
    /// [#FORM_TWO_BYTE].
    private final byte form;

    /// The [#form] of a packet without a header extension, or with one of a profile the layout does not read.
    private static final byte FORM_NONE = 0;
    /// The [#form] of a header extension of one-byte elements.
    private static final byte FORM_ONE_BYTE = 1;
    /// The [#form] of a header extension of two-byte elements.
    private static final byte FORM_TWO_BYTE = 2;

    private RtpPacket(ByteBuffer source, int start, int end, int csrcCount, int extensionProfile,
                      int extensionDataStart, int extensionDataEnd, int payloadStart, int payloadEnd, int[] elements,
                      boolean owned, byte form) {
        this.source = source;
        this.start = start;
        this.end = end;
        this.csrcCount = csrcCount;
        this.extensionProfile = extensionProfile;
        this.extensionDataStart = extensionDataStart;
        this.extensionDataEnd = extensionDataEnd;
        this.payloadStart = payloadStart;
        this.payloadEnd = payloadEnd;
        this.elements = elements;
        this.owned = owned;
        this.form = form;
    }

    /// Parses the packet between the position and the limit of `packet`.
    ///
    /// The buffer's position and limit are left unchanged; the view keeps a duplicate of it, so later changes to the
    /// buffer's position or limit do not affect the view, but changes to its content do.
    ///
    /// @param packet the buffer holding the packet
    /// @return a view of the packet
    /// @throws RtpFormatException if the bytes are not a version 2 RTP packet whose CSRC list, header extension and
    ///                            padding fit in them, or if a one-byte or two-byte extension element overruns the
    ///                            extension
    public static RtpPacket parse(ByteBuffer packet) throws RtpFormatException {
        Objects.requireNonNull(packet, "packet cannot be null");
        return parse(packet, ExtensionLayout.RFC8285, false);
    }

    /// Parses the packet between the position and the limit of `packet`, reading its header extension as `layout`
    /// frames it: a block whose profile is one of the layout's aliases is indexed as elements of that form, as one
    /// of the RFC 8285 profiles always is.
    ///
    /// The buffer's position and limit are left unchanged, as for [#parse(ByteBuffer)].
    ///
    /// @param packet the buffer holding the packet
    /// @param layout the framing of the header extension
    /// @return a view of the packet
    /// @throws RtpFormatException as [#parse(ByteBuffer)] does
    public static RtpPacket parse(ByteBuffer packet, ExtensionLayout layout) throws RtpFormatException {
        Objects.requireNonNull(packet, "packet cannot be null");
        Objects.requireNonNull(layout, "layout cannot be null");
        return parse(packet, layout, false);
    }

    /// Parses a packet that takes over `packet`, the whole array: the caller must not change the array afterwards,
    /// and [#copy()] returns the view itself instead of copying bytes that nothing else can change.
    ///
    /// @param packet the packet's bytes, which the view owns from now on
    /// @return a view of the packet
    /// @throws RtpFormatException as [#parse(ByteBuffer)] does
    public static RtpPacket parseOwned(byte[] packet) throws RtpFormatException {
        Objects.requireNonNull(packet, "packet cannot be null");
        return parse(ByteBuffer.wrap(packet), ExtensionLayout.RFC8285, true);
    }

    /// Parses a packet that takes over `packet`, as [#parseOwned(byte\[\])] does, reading its header extension as
    /// `layout` frames it, as [#parse(ByteBuffer, ExtensionLayout)] does.
    ///
    /// @param packet the packet's bytes, which the view owns from now on
    /// @param layout the framing of the header extension
    /// @return a view of the packet
    /// @throws RtpFormatException as [#parse(ByteBuffer)] does
    public static RtpPacket parseOwned(byte[] packet, ExtensionLayout layout) throws RtpFormatException {
        Objects.requireNonNull(packet, "packet cannot be null");
        Objects.requireNonNull(layout, "layout cannot be null");
        return parse(ByteBuffer.wrap(packet), layout, true);
    }

    private static RtpPacket parse(ByteBuffer packet, ExtensionLayout layout, boolean owned)
            throws RtpFormatException {
        // Read-only, so the slices the accessors hand out are read-only without a second view each
        var source = packet.asReadOnlyBuffer();
        var start = source.position();
        var end = source.limit();
        var length = end - start;
        if (length < FIXED_HEADER_LENGTH) {
            throw new RtpFormatException("RTP packet shorter than the fixed header: " + length);
        }
        var first = source.get(start) & 0xFF;
        if ((first & 0xC0) != 0x80) {
            throw new RtpFormatException("RTP version is not 2");
        }
        var csrcCount = first & 0x0F;
        var cursor = start + FIXED_HEADER_LENGTH + 4 * csrcCount;
        if (cursor > end) {
            throw new RtpFormatException("RTP CSRC list overruns the packet");
        }
        var extensionProfile = 0;
        var extensionDataStart = -1;
        var extensionDataEnd = -1;
        var elements = NO_ELEMENTS;
        var form = FORM_NONE;
        if ((first & 0x10) != 0) {
            if (cursor + 4 > end) {
                throw new RtpFormatException("RTP header extension header overruns the packet");
            }
            extensionProfile = source.getShort(cursor) & 0xFFFF;
            var words = source.getShort(cursor + 2) & 0xFFFF;
            extensionDataStart = cursor + 4;
            extensionDataEnd = extensionDataStart + 4 * words;
            if (extensionDataEnd > end) {
                throw new RtpFormatException("RTP header extension overruns the packet");
            }
            if (layout.isOneByte(extensionProfile)) {
                elements = parseOneByteElements(source, extensionDataStart, extensionDataEnd);
                form = FORM_ONE_BYTE;
            } else if (layout.isTwoByte(extensionProfile)) {
                elements = parseTwoByteElements(source, extensionDataStart, extensionDataEnd);
                form = FORM_TWO_BYTE;
            }
            cursor = extensionDataEnd;
        }
        var payloadEnd = end;
        if ((first & 0x20) != 0) {
            if (end == cursor) {
                throw new RtpFormatException("RTP padding bit set on a packet without room for the count");
            }
            var padding = source.get(end - 1) & 0xFF;
            if (padding == 0 || padding > end - cursor) {
                throw new RtpFormatException("RTP padding count out of range: " + padding);
            }
            payloadEnd = end - padding;
        }
        return new RtpPacket(source, start, end, csrcCount, extensionProfile, extensionDataStart, extensionDataEnd,
                cursor, payloadEnd, elements, owned, form);
    }

    private static int[] parseOneByteElements(ByteBuffer source, int from, int to) throws RtpFormatException {
        var count = scanOneByteElements(source, from, to, null);
        if (count == 0) {
            return NO_ELEMENTS;
        }
        var out = new int[count * 3];
        scanOneByteElements(source, from, to, out);
        return out;
    }

    /// Walks the one-byte elements, validating them and, when `out` is not `null`, recording each as id, value
    /// offset and length; one pass counts, so the array is allocated at its size.
    ///
    /// @return the number of elements
    private static int scanOneByteElements(ByteBuffer source, int from, int to, int[] out) throws RtpFormatException {
        var count = 0;
        var cursor = from;
        while (cursor < to) {
            var header = source.get(cursor) & 0xFF;
            if (header == 0) {
                cursor++;
                continue;
            }
            var id = header >>> 4;
            // RFC 8285 4.1.2: ID 0 with a non-zero length, like ID 15, ends the extension; the bytes after it are that
            // element's data, never further elements
            if (id == 0 || id == 15) {
                break;
            }
            var length = (header & 0x0F) + 1;
            if (cursor + 1 + length > to) {
                throw new RtpFormatException("one-byte extension element " + id + " overruns the extension");
            }
            if (out != null) {
                out[count * 3] = id;
                out[count * 3 + 1] = cursor + 1;
                out[count * 3 + 2] = length;
            }
            count++;
            cursor += 1 + length;
        }
        return count;
    }

    private static int[] parseTwoByteElements(ByteBuffer source, int from, int to) throws RtpFormatException {
        var count = scanTwoByteElements(source, from, to, null);
        if (count == 0) {
            return NO_ELEMENTS;
        }
        var out = new int[count * 3];
        scanTwoByteElements(source, from, to, out);
        return out;
    }

    /// Walks the two-byte elements like [#scanOneByteElements(ByteBuffer,int,int,int\[\])].
    ///
    /// @return the number of elements
    private static int scanTwoByteElements(ByteBuffer source, int from, int to, int[] out) throws RtpFormatException {
        var count = 0;
        var cursor = from;
        while (cursor < to) {
            var id = source.get(cursor) & 0xFF;
            if (id == 0) {
                cursor++;
                continue;
            }
            if (cursor + 2 > to) {
                throw new RtpFormatException("two-byte extension element " + id + " has no length");
            }
            var length = source.get(cursor + 1) & 0xFF;
            if (cursor + 2 + length > to) {
                throw new RtpFormatException("two-byte extension element " + id + " overruns the extension");
            }
            if (out != null) {
                out[count * 3] = id;
                out[count * 3 + 1] = cursor + 2;
                out[count * 3 + 2] = length;
            }
            count++;
            cursor += 2 + length;
        }
        return count;
    }

    /// {@return whether a datagram on a port shared by RTP and RTCP is RTCP: its second byte, the RTCP packet type,
    /// is in `192..223`}
    ///
    /// The test is meaningful only for a datagram whose first byte is in `128..191` (RTP or RTCP rather than STUN or
    /// DTLS). The buffer's position and limit are not changed.
    ///
    /// @param datagram the datagram, between its position and limit
    /// @spec https://www.rfc-editor.org/rfc/rfc5761.html RFC 5761: Multiplexing RTP Data and Control Packets on a Single Port
    public static boolean isRtcp(ByteBuffer datagram) {
        Objects.requireNonNull(datagram, "datagram cannot be null");
        if (datagram.remaining() < 2) {
            return false;
        }
        var type = datagram.get(datagram.position() + 1) & 0xFF;
        return type >= 192 && type <= 223;
    }

    /// {@return the payload type, `0..127`}
    public int payloadType() {
        return source.get(start + 1) & 0x7F;
    }

    /// {@return the marker bit}
    public boolean marker() {
        return (source.get(start + 1) & 0x80) != 0;
    }

    /// {@return the sequence number, `0..65535`}
    public int sequence() {
        return source.getShort(start + 2) & 0xFFFF;
    }

    /// {@return the RTP timestamp, an unsigned 32-bit value}
    public long timestamp() {
        return source.getInt(start + 4) & 0xFFFFFFFFL;
    }

    /// {@return the synchronization source, an unsigned 32-bit value}
    public long ssrc() {
        return source.getInt(start + 8) & 0xFFFFFFFFL;
    }

    /// {@return the contributing sources, unsigned 32-bit values in packet order; empty when there are none}
    public List<Long> csrcs() {
        if (csrcCount == 0) {
            return List.of();
        }
        var out = new Long[csrcCount];
        for (var i = 0; i < csrcCount; i++) {
            out[i] = source.getInt(start + FIXED_HEADER_LENGTH + 4 * i) & 0xFFFFFFFFL;
        }
        return List.of(out);
    }

    /// {@return the number of contributing sources, `0..15`}
    public int csrcCount() {
        return csrcCount;
    }

    /// {@return the contributing source at `index` in packet order, an unsigned 32-bit value}
    ///
    /// @param index the index, `0` to [#csrcCount()] exclusive
    /// @throws IndexOutOfBoundsException if `index` is out of range
    public long csrc(int index) {
        Objects.checkIndex(index, csrcCount);
        return source.getInt(start + FIXED_HEADER_LENGTH + 4 * index) & 0xFFFFFFFFL;
    }

    /// {@return the header fields as a detached record}
    public RtpHeader header() {
        return new RtpHeader(payloadType(), marker(), sequence(), timestamp(), ssrc(), csrcs(), extensionProfile);
    }

    /// {@return a read-only slice of the payload, without header and padding}
    public ByteBuffer payload() {
        return slice(payloadStart, payloadEnd);
    }

    /// {@return the payload length in bytes, without padding}
    public int payloadLength() {
        return payloadEnd - payloadStart;
    }

    /// {@return one byte of the payload, unsigned, read in place without a view of the payload}
    ///
    /// A depacketizer reads a payload header through it, as a jitter buffer parses every packet.
    ///
    /// @param index the index of the byte within the payload
    /// @throws IndexOutOfBoundsException if `index` is not within `0` and [#payloadLength()]
    public int payloadByte(int index) {
        Objects.checkIndex(index, payloadEnd - payloadStart);
        return source.get(payloadStart + index) & 0xFF;
    }

    /// {@return a read-only slice of the whole packet, header and padding included}
    public ByteBuffer buffer() {
        return slice(start, end);
    }

    /// {@return the packet length in bytes, header and padding included}
    public int length() {
        return end - start;
    }

    /// {@return the header length in bytes: the fixed header, the CSRC list and the header extension}
    public int headerLength() {
        return payloadStart - start;
    }

    /// {@return the number of padding bytes at the end of the packet, the count byte included; `0` without padding}
    public int paddingLength() {
        return end - payloadEnd;
    }

    /// {@return whether the packet has a header extension}
    public boolean hasExtension() {
        return extensionDataStart >= 0;
    }

    /// {@return the "defined by profile" field of the header extension, or `0` when the packet has none}
    public int extensionProfile() {
        return extensionProfile;
    }

    /// {@return whether the header extension uses the RFC 8285 two-byte element form, under `0x100X` or the
    /// two-byte alias of the layout the packet was parsed with}
    public boolean hasTwoByteExtensions() {
        return form == FORM_TWO_BYTE;
    }

    /// {@return whether the header extension was read as elements of either RFC 8285 form; `false` without an
    /// extension, or for an opaque one, whose bytes only [#extensionData()] reaches}
    public boolean hasExtensionElements() {
        return form != FORM_NONE;
    }

    /// {@return a read-only slice of the whole header extension data after its 4-byte header; empty when the packet
    /// has no header extension}
    public Optional<ByteBuffer> extensionData() {
        return extensionDataStart < 0 ? Optional.empty() : Optional.of(slice(extensionDataStart, extensionDataEnd));
    }

    /// Returns the value of the first header extension element with an id.
    ///
    /// The id is the one negotiated for the extension's URI (see `HeaderExtensionMap` in the
    /// `com.github.auties00.parley.rtp.extension` package).
    ///
    /// @param id the element id, `1..255`
    /// @return a read-only slice of the element's value, or empty when the packet has no such element
    public Optional<ByteBuffer> extension(int id) {
        var index = elementIndex(id);
        return index < 0 ? Optional.empty()
                : Optional.of(slice(elements[index + 1], elements[index + 1] + elements[index + 2]));
    }

    /// Returns one byte of the value of the first header extension element with an id, without creating a view of
    /// the value, as a per-packet reader such as the audio level one needs.
    ///
    /// @param id    the element id, `1..255`
    /// @param index the index of the byte in the value, from `0`
    /// @return the byte, `0..255`, or `-1` when the packet has no such element or its value is shorter
    public int extensionByte(int id, int index) {
        var element = elementIndex(id);
        if (element < 0 || index < 0 || index >= elements[element + 2]) {
            return -1;
        }
        return source.get(elements[element + 1] + index) & 0xFF;
    }

    /// Returns the absolute index of an element's value in the buffer this packet was parsed from.
    ///
    /// The packet's owner uses it to rewrite a reserved element in place, such as the transport-wide sequence
    /// number stamped at send time; the index is relative to index zero of that buffer, not to its position.
    ///
    /// @param id the element id, `1..255`
    /// @return the index of the first value byte, or empty when the packet has no such element
    public OptionalInt extensionOffset(int id) {
        var index = elementIndex(id);
        return index < 0 ? OptionalInt.empty() : OptionalInt.of(elements[index + 1]);
    }

    /// Returns where the value of the first header extension element with an id lies, as a per-packet reader that
    /// must not allocate needs: the [#extensionOffset(int)] of the value and its length, without an optional or a
    /// view.
    ///
    /// @param id the element id, `1..255`
    /// @return the offset of the value in the buffer this packet was parsed from, shifted left by 32 bits, ORed with
    ///         the value's length; or `-1` when the packet has no such element
    public long extensionRange(int id) {
        var index = elementIndex(id);
        return index < 0 ? -1 : (long) elements[index + 1] << 32 | elements[index + 2];
    }

    /// {@return the read-only buffer the packet was parsed from, which the absolute indices of
    /// [#extensionOffset(int)] and [#extensionRange(int)] count into}
    ///
    /// It is the view's own buffer, shared with every caller and not a copy, so that a reader of an element in place,
    /// such as a header extension codec, allocates nothing: read it only with absolute gets, since its position and
    /// limit are unspecified and another reader may move them.
    public ByteBuffer backingBuffer() {
        return source;
    }

    /// {@return the absolute index of the packet's first byte in [#backingBuffer()]}
    ///
    /// With [#headerLength()] and [#payloadLength()] it locates the header and the payload in that buffer, so a
    /// reader copies or reads them by absolute index without a slice of the packet.
    public int offset() {
        return start;
    }

    /// {@return the number of RFC 8285 header extension elements, in packet order; `0` without any}
    ///
    /// With [#extensionId(int)] and [#extensionValue(int)] it walks the elements without the list
    /// [#extensionIds()] builds, as a per-packet reader such as a forwarder needs.
    public int extensionCount() {
        return elements.length / 3;
    }

    /// {@return the id of the header extension element at `index` in packet order}
    ///
    /// @param index the index, `0` to [#extensionCount()] exclusive
    /// @throws IndexOutOfBoundsException if `index` is out of range
    public int extensionId(int index) {
        Objects.checkIndex(index, elements.length / 3);
        return elements[index * 3];
    }

    /// {@return a read-only slice of the value of the header extension element at `index` in packet order}
    ///
    /// @param index the index, `0` to [#extensionCount()] exclusive
    /// @throws IndexOutOfBoundsException if `index` is out of range
    public ByteBuffer extensionValue(int index) {
        Objects.checkIndex(index, elements.length / 3);
        var offset = elements[index * 3 + 1];
        return slice(offset, offset + elements[index * 3 + 2]);
    }

    /// {@return the ids of the header extension elements, in packet order; empty for a packet without RFC 8285
    /// elements}
    public List<Integer> extensionIds() {
        var out = new ArrayList<Integer>(elements.length / 3);
        for (var i = 0; i < elements.length; i += 3) {
            out.add(elements[i]);
        }
        return List.copyOf(out);
    }

    /// {@return a view of the packet over bytes nothing else can change: this view when it already owns its bytes
    /// (it is a copy, or came from [#parseOwned(byte\[\])]), otherwise a view of a copy in a new heap buffer}
    public RtpPacket copy() {
        if (owned) {
            return this;
        }
        var bytes = new byte[end - start];
        source.get(start, bytes);
        var delta = -start;
        var shifted = elements.clone();
        for (var i = 1; i < shifted.length; i += 3) {
            shifted[i] += delta;
        }
        return new RtpPacket(ByteBuffer.wrap(bytes).asReadOnlyBuffer(), 0, bytes.length, csrcCount, extensionProfile,
                extensionDataStart < 0 ? -1 : extensionDataStart + delta,
                extensionDataEnd < 0 ? -1 : extensionDataEnd + delta,
                payloadStart + delta, payloadEnd + delta, shifted, true, form);
    }

    private int elementIndex(int id) {
        for (var i = 0; i < elements.length; i += 3) {
            if (elements[i] == id) {
                return i;
            }
        }
        return -1;
    }

    private ByteBuffer slice(int from, int to) {
        return source.slice(from, to - from);
    }

    static void checkUint32(long value, String name) {
        if (value < 0 || value > 0xFFFFFFFFL) {
            throw new IllegalArgumentException(name + " must be an unsigned 32-bit value: " + value);
        }
    }

    @Override
    public String toString() {
        return "RtpPacket[pt=" + payloadType() + ", seq=" + sequence() + ", ts=" + timestamp() + ", ssrc="
                + ssrc() + ", marker=" + marker() + ", payload=" + payloadLength() + "B]";
    }
}
