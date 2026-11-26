package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.Av1FrameMetadata;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Resolution;
import com.github.auties00.parley.media.VideoPresentation;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;

/// The AV1 depacketizer of the AV1 RTP payload format.
///
/// It reassembles the OBU elements of the packets, joining fragments across packets, and writes them back in
/// low-overhead bitstream format, each OBU with `obu_has_size_field` set and its size, after a temporal delimiter of
/// its own (a frame of a higher spatial layer, which continues the temporal unit of the layer below, gets none).
/// Temporal delimiter and tile list OBUs the sender kept are ignored, as the format requires of a receiver. A frame
/// is a key frame when its
/// first packet sets `N`, or when it carries a sequence header and a shown key frame. The resolution is the maximum
/// frame size of the latest sequence header.
///
/// @spec https://aomediacodec.github.io/av1-rtp-spec/ RTP Payload Format For AV1 (v1.0.0)
final class Av1Depacketizer implements FrameDepacketizer {
    /// A temporal delimiter OBU with its size field: type 2, `obu_has_size_field` set, size zero.
    private static final byte[] TEMPORAL_DELIMITER = {0x12, 0x00};

    /// The latest sequence header fields of the stream.
    private Optional<Obus.SequenceInfo> sequence = Optional.empty();

    /// The codec of the format, which every frame names.
    private final Optional<Codec> codec;

    /// Creates a depacketizer.
    Av1Depacketizer(Codec codec) {
        this.codec = Optional.of(codec);
    }

    /// The bounds of the OBU elements [#walk(ByteBuffer)] found last, offset and length in turn, reused from packet to
    /// packet; a depacketizer is not safe for concurrent use.
    private int[] scratch = new int[8];

    /// The aggregation header of one packet.
    ///
    /// The bounds of its OBU elements are found again when the frame is assembled, so a held packet keeps nothing per
    /// element: a packet of many tiny elements would otherwise hold several times its own size.
    ///
    /// @param header the aggregation header byte
    /// @spec https://aomediacodec.github.io/av1-rtp-spec/#44-av1-aggregation-header RTP Payload Format For AV1, section 4.4: AV1 Aggregation Header
    record Aggregation(int header) implements PayloadHeader {
        /// {@return the `Z` bit: the first element continues an OBU of the previous packet}
        boolean continuation() {
            return (header & 0x80) != 0;
        }

        /// {@return the `Y` bit: the last element continues in the next packet}
        boolean continues() {
            return (header & 0x40) != 0;
        }

        /// {@return the `N` bit: the packet starts a coded video sequence}
        boolean newSequence() {
            return (header & 0x08) != 0;
        }
    }

    /// Validates the aggregation header and OBU elements of a payload, writing the bounds of every element into
    /// [#scratch].
    ///
    /// @param payload the payload, from position to limit; not moved
    /// @return the number of elements
    /// @throws PayloadFormatException if the payload is truncated, sets `N` on a continuation, has an element that
    ///                                overruns the payload or is empty, or holds a number of elements other than `W`
    private int walk(ByteBuffer payload) throws PayloadFormatException {
        if (payload.remaining() < 2) {
            throw new PayloadFormatException("truncated AV1 payload");
        }
        var start = payload.position();
        var limit = payload.limit();
        var header = Payloads.u8(payload, start);
        var count = (header >>> 4) & 0x03;
        if ((header & 0x08) != 0 && (header & 0x80) != 0) {
            throw new PayloadFormatException("AV1 N bit on a continuation packet");
        }
        var found = 0;
        var offset = start + 1;
        while (offset < limit) {
            int length;
            if (count != 0 && found == count - 1) {
                length = limit - offset;
            } else {
                var field = Obus.readLeb128(payload, offset, limit);
                var value = Obus.leb128Value(field);
                offset += Obus.leb128Width(field);
                if (value > limit - offset) {
                    throw new PayloadFormatException("AV1 OBU element overruns the payload");
                }
                length = (int) value;
            }
            if (length == 0) {
                throw new PayloadFormatException("empty AV1 OBU element");
            }
            if (2 * found + 2 > scratch.length) {
                scratch = Arrays.copyOf(scratch, 2 * scratch.length);
            }
            scratch[2 * found] = offset - start;
            scratch[2 * found + 1] = length;
            found++;
            offset += length;
        }
        if (found == 0 || count != 0 && found != count) {
            throw new PayloadFormatException("AV1 element count does not match W");
        }
        return found;
    }

    @Override
    public ParsedPacket parse(RtpPacket packet, Optional<DependencyDescriptor> descriptor)
            throws PayloadFormatException {
        var payload = packet.payload();
        var count = walk(payload);
        var aggregation = new Aggregation(Payloads.u8(payload, payload.position()));
        var newSequence = aggregation.newSequence();
        var keyFrame = newSequence;
        var start = false;
        var temporal = 0;
        var spatial = 0;
        if (!aggregation.continuation()) {
            var first = 0;
            var obuHeader = Payloads.u8(payload, payload.position() + scratch[0]);
            var type = (obuHeader >>> 3) & 0x0F;
            var delimited = false;
            while (type == Obus.TEMPORAL_DELIMITER && first + 1 < count) {
                delimited = true;
                first++;
                obuHeader = Payloads.u8(payload, payload.position() + scratch[2 * first]);
                type = (obuHeader >>> 3) & 0x0F;
            }
            delimited |= type == Obus.TEMPORAL_DELIMITER;
            var offset = payload.position() + scratch[2 * first];
            var length = scratch[2 * first + 1];
            keyFrame |= type == Obus.SEQUENCE_HEADER;
            start = newSequence || delimited || type == Obus.SEQUENCE_HEADER || type == Obus.FRAME_HEADER
                    || type == Obus.FRAME;
            if ((obuHeader & 0x04) != 0 && length > 1) {
                var ext = Payloads.u8(payload, offset + 1);
                temporal = ext >>> 5;
                spatial = (ext >>> 3) & 0x03;
            }
        }
        return ParsedPacket.of(packet, start, packet.marker(), false, keyFrame, spatial, temporal, descriptor,
                aggregation);
    }

    /// One OBU of a frame: the OBU parsed from its first element, then the elements it continues with.
    ///
    /// The payload of `obu` and the `tail` stay views of the packets, so each byte is copied once, into the frame.
    ///
    /// @param obu      the OBU, whose payload is the part its first element carries
    /// @param tail     the payload in the following elements of a fragmented OBU, empty otherwise
    /// @param tailSize the bytes of `tail`
    private record Part(Obus.Obu obu, List<ByteBuffer> tail, int tailSize) {
        /// {@return the length of the whole payload}
        int payloadSize() {
            return obu.payload().remaining() + tailSize;
        }
    }

    @Override
    public EncodedFrame assemble(List<ParsedPacket> packetsOfOneFrame) throws PayloadFormatException {
        Payloads.checkRun(packetsOfOneFrame);
        var parts = new ArrayList<Part>();
        List<ByteBuffer> pending = null;
        var newSequence = false;
        for (var p = 0; p < packetsOfOneFrame.size(); p++) {
            var parsed = packetsOfOneFrame.get(p);
            var aggregation = Payloads.header(parsed, Aggregation.class);
            if (p == 0) {
                if (aggregation.continuation()) {
                    throw new PayloadFormatException("AV1 frame starts with a continuation");
                }
                newSequence = aggregation.newSequence();
            } else if (aggregation.continuation() != (pending != null)) {
                throw new PayloadFormatException("AV1 fragment continuity broken");
            }
            var payload = parsed.packet().payload();
            var count = walk(payload);
            var bounds = scratch;
            for (var i = 0; i < count; i++) {
                var element = payload.slice(payload.position() + bounds[2 * i], bounds[2 * i + 1]);
                var last = i == count - 1 && aggregation.continues();
                if (i == 0 && pending != null) {
                    pending.add(element);
                    if (!last) {
                        keep(parts, part(pending));
                        pending = null;
                    }
                } else if (last) {
                    pending = new ArrayList<>();
                    pending.add(element);
                } else {
                    keep(parts, new Part(Obus.parse(element, 0, element.limit(), false), List.of(), 0));
                }
            }
        }
        if (pending != null) {
            throw new PayloadFormatException("AV1 frame ends inside a fragmented OBU");
        }
        var firstLayer = parts.stream().map(Part::obu).filter(Obus.Obu::extension).findFirst()
                .map(Obus.Obu::spatialId).orElse(0);
        var delimiter = firstLayer == 0;
        var total = delimiter ? (long) TEMPORAL_DELIMITER.length : 0L;
        var hasSequenceHeader = false;
        var shownKeyFrame = false;
        var temporal = 0;
        var spatial = 0;
        var layerKnown = false;
        for (var part : parts) {
            var obu = part.obu();
            if (obu.type() == Obus.SEQUENCE_HEADER) {
                hasSequenceHeader = true;
                var info = Obus.parseSequenceHeader(obu.payload());
                if (info.isPresent()) {
                    sequence = info;
                }
            }
            if ((obu.type() == Obus.FRAME || obu.type() == Obus.FRAME_HEADER) && hasSequenceHeader && !shownKeyFrame) {
                shownKeyFrame = Obus.isKeyFrame(obu.payload(),
                        sequence.map(Obus.SequenceInfo::reducedStillPictureHeader).orElse(false));
            }
            if (obu.extension() && !layerKnown) {
                temporal = obu.temporalId();
                spatial = obu.spatialId();
                layerKnown = true;
            }
            total += obu.header().length + Obus.leb128Size(part.payloadSize()) + part.payloadSize();
        }
        if (total > Integer.MAX_VALUE - 8) {
            throw new PayloadFormatException("AV1 frame too large");
        }
        var out = ByteBuffer.allocate((int) total);
        if (delimiter) {
            out.put(TEMPORAL_DELIMITER);
        }
        for (var part : parts) {
            var header = part.obu().header();
            out.put((byte) (header[0] | 0x02));
            if (header.length > 1) {
                out.put(header[1]);
            }
            Obus.writeLeb128(out, part.payloadSize());
            out.put(part.obu().payload().duplicate());
            for (var index = 0; index < part.tail().size(); index++) {
                out.put(part.tail().get(index).duplicate());
            }
        }
        var keyFrame = newSequence || shownKeyFrame;
        var resolution = sequence.flatMap(Obus.SequenceInfo::maxResolution);
        var metadata = new Av1FrameMetadata(spatial, temporal, hasSequenceHeader, newSequence,
                resolution, OptionalLong.empty(), List.of());
        return new EncodedFrame(MediaKind.VIDEO, out.flip(), packetsOfOneFrame.getFirst().packet().timestamp(), keyFrame,
                Optional.empty(), metadata, codec, VideoPresentation.none());
    }

    /// Adds a reassembled OBU to the frame, unless it is a temporal delimiter or a tile list, which receivers must
    /// ignore: a delimiter the sender kept would split the temporal unit, and a tile list is only valid in
    /// large-scale-tile decoding.
    ///
    /// @spec https://aomediacodec.github.io/av1-rtp-spec/#5-packetization-rules RTP Payload Format For AV1, section 5: Packetization rules
    private static void keep(List<Part> parts, Part part) {
        var type = part.obu().type();
        if (type != Obus.TEMPORAL_DELIMITER && type != Obus.TILE_LIST) {
            parts.add(part);
        }
    }

    /// {@return the OBU a run of fragments carries}
    ///
    /// The payload stays in the fragments, except for a sequence header, which is parsed whole, an OBU with a size
    /// field, whose payload may end before its last fragment, and an OBU whose first fragment holds no payload byte,
    /// whose header is needed whole; those, all small or rare, are joined into one array.
    ///
    /// @param fragments the elements of the OBU, in order, at least two
    private static Part part(List<ByteBuffer> fragments) throws PayloadFormatException {
        var first = fragments.getFirst();
        var header = first.get(first.position()) & 0xFF;
        var headerLength = (header & 0x04) != 0 ? 2 : 1;
        var type = (header >>> 3) & 0x0F;
        var tailSize = 0L;
        for (var index = 1; index < fragments.size(); index++) {
            tailSize += fragments.get(index).remaining();
        }
        if (first.remaining() + tailSize > Integer.MAX_VALUE - 8) {
            throw new PayloadFormatException("AV1 OBU too large");
        }
        if ((header & 0x02) == 0 && type != Obus.SEQUENCE_HEADER && first.remaining() > headerLength) {
            return new Part(Obus.parse(first, first.position(), first.limit(), false),
                    List.copyOf(fragments.subList(1, fragments.size())), (int) tailSize);
        }
        var joined = ByteBuffer.allocate((int) (first.remaining() + tailSize));
        for (var index = 0; index < fragments.size(); index++) {
            joined.put(fragments.get(index).duplicate());
        }
        return new Part(Obus.parse(joined, 0, joined.capacity(), false), List.of(), 0);
    }

    /// {@return the maximum frame size of the latest sequence header, for tests}
    Optional<Resolution> lastResolution() {
        return sequence.flatMap(Obus.SequenceInfo::maxResolution);
    }
}
