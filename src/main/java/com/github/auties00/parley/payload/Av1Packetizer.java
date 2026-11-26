package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Av1FrameMetadata;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.ThreadLocalRandom;

/// The AV1 packetizer of the AV1 RTP payload format.
///
/// A frame is a temporal unit (or one layer frame of it) in low-overhead bitstream format. The packetizer drops the
/// temporal delimiter, tile list and padding OBUs, clears `obu_has_size_field` and removes the size of every OBU, and
/// packs the OBU elements greedily: each packet holds as many elements as fit, an element that does not fit is
/// fragmented across packets (`Z` and `Y`), and the last element of a packet with at most three omits its length
/// (`W`). A temporal unit holding frames of several layers is split into its layer frames, which never share a
/// packet, because every OBU with an extension header in one packet must carry the same spatial and temporal ids; the
/// marker is set on the last packet of the unit. The first packet of a key frame that carries a sequence header sets
/// `N`.
///
/// With [PacketizerConfig#dependencyDescriptor()] every packet also carries a dependency descriptor. Its template
/// structure has one template, and one decode target, per spatial and temporal layer up to the highest the latest
/// sequence header's operating points name, or, when they name none, the highest seen (at least three temporal
/// layers), with no chains; when a descriptor attaching that structure could exceed the 255 bytes of an RTP header
/// extension element, it has one decode target per spatial layer instead, each at the highest temporal layer. Only the
/// first packet of a key frame (or of the first frame sent) attaches it, as the payload format requires: a frame in a
/// layer the current structure lacks uses the template of the closest layer it has, with its own decode target
/// indications and references, until the next key frame attaches a structure covering it. Each layer frame of a
/// temporal unit has descriptors of its own (frame number, layer ids, start and end of frame), and a structure
/// attached to the unit's first layer frame covers every layer of the unit. Each frame
/// names its references explicitly: a base temporal layer frame the previous frame of its spatial layer's base, a
/// higher temporal layer frame the latest frame of a lower temporal layer of its spatial layer, and a higher spatial
/// layer of a key frame the frame below it; these are the references of the usual `LxTy` scalability modes.
///
/// @spec https://aomediacodec.github.io/av1-rtp-spec/ RTP Payload Format For AV1 (v1.0.0)
/// @spec https://aomediacodec.github.io/av1-rtp-spec/#dependency-descriptor-rtp-header-extension RTP Payload Format For AV1, Appendix A: Dependency Descriptor RTP Header Extension
final class Av1Packetizer implements Packetizer {
    /// The fewest temporal layers a template structure describes, so a stream that starts with base layer frames does
    /// not need a new structure for its first enhancement frame.
    private static final int MIN_TEMPORAL_LAYERS = 3;

    /// The longest value of an RTP header extension element (RFC 8285, two-byte header).
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8285.html RFC 8285: A General Mechanism for RTP Header Extensions
    private static final int MAX_DESCRIPTOR_LENGTH = 255;

    /// The largest payload.
    private final int maxPayloadSize;

    /// Whether to write the dependency descriptor.
    private final boolean dependencyDescriptor;

    /// The frame counter, whose low 16 bits are the frame number.
    private long frameCounter = ThreadLocalRandom.current().nextInt(0x10000);

    /// The current template structure, or `null` before the first frame.
    private DependencyDescriptor.TemplateStructure structure;

    /// The highest spatial layer of [#structure].
    private int structureSpatialLayers;

    /// The highest temporal layer of [#structure].
    private int structureTemporalLayers;

    /// The highest spatial layer of any frame sent.
    private int highestSpatial;

    /// The highest temporal layer of any frame sent.
    private int highestTemporal;

    /// The union of the operating points' `operating_point_idc` of the latest sequence header, `0` when it names no
    /// layers or before the first one.
    private int operatingPointIdc;

    /// Whether [#structure] has one decode target per spatial layer, at the highest temporal layer, rather than one per
    /// spatial and temporal layer.
    private boolean compactTargets;

    /// The counter of the latest frame of each spatial and temporal layer, `-1` for none.
    private final long[][] latest = new long[4][8];

    /// Creates a packetizer.
    Av1Packetizer(PacketizerConfig config) {
        this.maxPayloadSize = config.maxPayloadSize();
        this.dependencyDescriptor = config.dependencyDescriptor();
        for (var layer : latest) {
            Arrays.fill(layer, -1);
        }
    }

    /// One piece of an OBU element in a packet.
    ///
    /// @param obu     the OBU whose element (its header without size field, then its payload) the piece is from
    /// @param offset  the offset of the piece in the element
    /// @param length  the length of the piece
    private record Piece(Obus.Obu obu, int offset, int length) {
        /// {@return how many of the piece's bytes come from the element's header}
        int headerLength() {
            return Math.max(0, Math.min(obu.header().length, offset + length) - offset);
        }

        /// {@return the offset in the element's payload of the piece's first payload byte}
        int payloadOffset() {
            return Math.max(offset, obu.header().length) - obu.header().length;
        }

        /// {@return how many of the piece's bytes come from the element's payload}
        int payloadLength() {
            return length - headerLength();
        }
    }

    /// The OBU elements of one layer frame of a temporal unit.
    ///
    /// @param elements the OBUs to send, in bitstream order; the packetizer's own list
    /// @param spatial  the spatial layer, `0..3`
    /// @param temporal the temporal layer, `0..7`
    private record LayerFrame(List<Obus.Obu> elements, int spatial, int temporal) {
    }

    /// {@inheritDoc}
    ///
    /// @implNote This implementation writes the aggregation header, the `leb128` lengths, the OBU headers and every
    /// piece but the last of a packet into a small header buffer, and hands out the last piece's OBU payload bytes as
    /// a slice of the frame's buffer, which is all of a packet's bulk in the usual unit of small OBUs followed by one
    /// large frame OBU.
    @Override
    public List<PacketizedPayload> packetize(EncodedFrame frame) {
        Payloads.checkKind(frame, MediaKind.VIDEO);
        var obus = Obus.parseTemporalUnit(frame.data());
        var layers = layerFrames(obus, frame);
        var sequenceHeader = false;
        for (var obu : obus) {
            if (obu.type() == Obus.SEQUENCE_HEADER) {
                sequenceHeader = true;
                if (dependencyDescriptor) {
                    Obus.parseSequenceHeader(obu.payload())
                            .ifPresent(info -> operatingPointIdc = info.operatingPointIdc());
                }
            }
        }
        var unitSpatial = 0;
        var unitTemporal = 0;
        for (var layer : layers) {
            unitSpatial = Math.max(unitSpatial, layer.spatial());
            unitTemporal = Math.max(unitTemporal, layer.temporal());
        }
        var packets = new ArrayList<List<Piece>>();
        List<ByteBuffer> descriptors = dependencyDescriptor ? new ArrayList<>() : List.of();
        for (var layer : layers) {
            var start = packets.size();
            pack(layer.elements(), packets);
            if (dependencyDescriptor) {
                descriptors.addAll(descriptors(frame.keyFrame(), layer.spatial(), layer.temporal(),
                        packets.size() - start, unitSpatial, unitTemporal));
            }
        }
        var newSequence = frame.keyFrame() && sequenceHeader;
        var result = new ArrayList<PacketizedPayload>(packets.size());
        for (var p = 0; p < packets.size(); p++) {
            var pieces = packets.get(p);
            var first = pieces.getFirst();
            var last = pieces.getLast();
            var continuation = first.offset() > 0;
            var continues = last.offset() + last.length() < last.obu().elementLength();
            var count = pieces.size() <= 3 ? pieces.size() : 0;
            var size = 1 + last.headerLength();
            for (var i = 0; i < pieces.size(); i++) {
                var length = pieces.get(i).length();
                var lastPiece = i == pieces.size() - 1;
                size += (lastPiece ? 0 : length) + (count != 0 && lastPiece ? 0 : Obus.leb128Size(length));
            }
            var out = ByteBuffer.allocate(size);
            out.put((byte) ((continuation ? 0x80 : 0) | (continues ? 0x40 : 0) | count << 4
                    | (newSequence && p == 0 ? 0x08 : 0)));
            for (var i = 0; i < pieces.size(); i++) {
                var piece = pieces.get(i);
                var lastPiece = i == pieces.size() - 1;
                if (count == 0 || !lastPiece) {
                    Obus.writeLeb128(out, piece.length());
                }
                var headerLength = piece.headerLength();
                if (headerLength > 0) {
                    out.put(piece.obu().header(), piece.offset(), headerLength);
                }
                if (!lastPiece) {
                    var length = piece.payloadLength();
                    out.put(out.position(), piece.obu().payload(),
                            piece.obu().payload().position() + piece.payloadOffset(), length);
                    out.position(out.position() + length);
                }
            }
            var payload = last.obu().payload();
            var body = payload.slice(payload.position() + last.payloadOffset(), last.payloadLength());
            var marker = p == packets.size() - 1;
            result.add(descriptors.isEmpty() ? PacketizedPayload.of(out.flip(), body, marker)
                    : new PacketizedPayload(out.flip(), body, marker,
                    Map.of(HeaderExtensionUris.DEPENDENCY_DESCRIPTOR, descriptors.get(p))));
        }
        return List.copyOf(result);
    }

    /// {@return the layer frames of a temporal unit, in bitstream order}
    ///
    /// A layer frame starts at every OBU whose extension header names other spatial or temporal ids than the OBUs
    /// with an extension header before it; an OBU without an extension header joins the layer frame it follows. A
    /// unit without any extension header is one layer frame of the layer its [Av1FrameMetadata] names.
    ///
    /// @param obus  the unit's OBUs
    /// @param frame the frame holding the unit
    /// @throws IllegalArgumentException if the unit holds no OBU to send
    private static List<LayerFrame> layerFrames(List<Obus.Obu> obus, EncodedFrame frame) {
        var result = new ArrayList<LayerFrame>();
        var elements = new ArrayList<Obus.Obu>();
        var spatial = -1;
        var temporal = -1;
        for (var obu : obus) {
            if (obu.type() == Obus.TEMPORAL_DELIMITER || obu.type() == Obus.TILE_LIST || obu.type() == Obus.PADDING) {
                continue;
            }
            if (obu.extension()) {
                if (spatial >= 0 && (obu.spatialId() != spatial || obu.temporalId() != temporal)) {
                    result.add(new LayerFrame(elements, spatial, temporal));
                    elements = new ArrayList<>();
                }
                spatial = obu.spatialId();
                temporal = obu.temporalId();
            }
            elements.add(obu);
        }
        if (elements.isEmpty()) {
            throw new IllegalArgumentException("AV1 temporal unit without OBUs to send");
        }
        if (spatial < 0) {
            var metadata = frame.metadata() instanceof Av1FrameMetadata av1 ? av1 : Av1FrameMetadata.none();
            spatial = metadata.spatialId();
            temporal = metadata.temporalId();
        }
        result.add(new LayerFrame(elements, spatial, temporal));
        return result;
    }

    /// Packs OBU elements greedily into packets appended to `packets`, the first of them a new packet: each packet
    /// holds as many elements as fit, and an element that does not fit is fragmented across packets.
    private void pack(List<Obus.Obu> elements, List<List<Piece>> packets) {
        var capacity = maxPayloadSize - 1;
        var current = new ArrayList<Piece>();
        var used = 0;
        for (var element : elements) {
            var elementLength = element.elementLength();
            var offset = 0;
            while (offset < elementLength) {
                var space = capacity - used;
                var length = Math.min(elementLength - offset, space - 1);
                while (length > 0 && length + Obus.leb128Size(length) > space) {
                    length--;
                }
                if (length <= 0) {
                    packets.add(current);
                    current = new ArrayList<>();
                    used = 0;
                    continue;
                }
                current.add(new Piece(element, offset, length));
                used += length + Obus.leb128Size(length);
                offset += length;
                if (offset < elementLength) {
                    packets.add(current);
                    current = new ArrayList<>();
                    used = 0;
                }
            }
        }
        if (!current.isEmpty()) {
            packets.add(current);
        }
    }

    /// {@return the dependency descriptor value of each packet of a layer frame}
    ///
    /// @param keyFrame     whether the frame is a key frame
    /// @param spatial      the frame's spatial layer, `0..3`
    /// @param temporal     the frame's temporal layer, `0..7`
    /// @param count        the number of packets
    /// @param unitSpatial  the highest spatial layer of the frame's temporal unit, so a structure the unit's first
    ///                     layer frame attaches covers the layer frames after it
    /// @param unitTemporal the highest temporal layer of the frame's temporal unit
    private List<ByteBuffer> descriptors(boolean keyFrame, int spatial, int temporal, int count,
                                         int unitSpatial, int unitTemporal) {
        var key = keyFrame && spatial == 0;
        highestSpatial = Math.max(highestSpatial, Math.max(spatial, unitSpatial));
        highestTemporal = Math.max(highestTemporal, Math.max(temporal, unitTemporal));
        // The payload format allows a structure only on the first packet of a coded video sequence, and a receiver
        // takes a packet that attaches one for the start of a key frame
        var attach = structure == null || key;
        if (attach) {
            var namedSpatial = 31 - Integer.numberOfLeadingZeros(operatingPointIdc >>> 8 & 0xF);
            var namedTemporal = 31 - Integer.numberOfLeadingZeros(operatingPointIdc & 0xFF);
            structureSpatialLayers = Math.max(operatingPointIdc != 0 ? namedSpatial : highestSpatial,
                    Math.max(spatial, unitSpatial));
            structureTemporalLayers = Math.max(Math.max(operatingPointIdc != 0 ? namedTemporal : highestTemporal,
                    Math.max(temporal, unitTemporal)), MIN_TEMPORAL_LAYERS - 1);
            compactTargets = false;
            structure = structure(structureSpatialLayers, structureTemporalLayers, false);
            if (worstCaseLength(structure) > MAX_DESCRIPTOR_LENGTH) {
                compactTargets = true;
                structure = structure(structureSpatialLayers, structureTemporalLayers, true);
            }
        }
        if (key) {
            for (var layer : latest) {
                Arrays.fill(layer, -1);
            }
        }
        frameCounter++;
        var references = new ArrayList<Integer>();
        if (!key) {
            long reference = -1;
            if (keyFrame && spatial > 0) {
                reference = latest[spatial - 1][0];
            } else if (temporal == 0) {
                reference = latest[spatial][0];
            } else {
                for (var lower = 0; lower < temporal; lower++) {
                    reference = Math.max(reference, latest[spatial][lower]);
                }
            }
            if (reference >= 0 && frameCounter - reference <= 4096) {
                references.add((int) (frameCounter - reference));
            }
        }
        latest[spatial][temporal] = frameCounter;
        var templateSpatial = Math.min(spatial, structureSpatialLayers);
        var templateTemporal = Math.min(temporal, structureTemporalLayers);
        var indications = indications(templateSpatial, templateTemporal, structureSpatialLayers,
                structureTemporalLayers, compactTargets, keyFrame ? DependencyDescriptor.DecodeTargetIndication.SWITCH
                        : DependencyDescriptor.DecodeTargetIndication.REQUIRED);
        var templateIndex = templateSpatial * (structureTemporalLayers + 1) + templateTemporal;
        var result = new ArrayList<ByteBuffer>(count);
        for (var p = 0; p < count; p++) {
            var descriptor = new DependencyDescriptor(p == 0, p == count - 1, templateIndex,
                    (int) (frameCounter & 0xFFFF), attach && p == 0 ? Optional.of(structure) : Optional.empty(),
                    OptionalLong.empty(), templateSpatial, templateTemporal, indications, references, List.of());
            var value = ByteBuffer.allocate(descriptor.encodedLength(structure));
            descriptor.writeTo(value, structure);
            result.add(value.flip().asReadOnlyBuffer());
        }
        return result;
    }

    /// {@return the template structure of a stream with layers up to `spatialLayers` and `temporalLayers`: one
    /// template per layer pair, spatial major, without chains}
    ///
    /// @param compact whether the structure has one decode target per spatial layer, at the highest temporal layer,
    ///                rather than one per layer pair
    private static DependencyDescriptor.TemplateStructure structure(int spatialLayers, int temporalLayers,
                                                                    boolean compact) {
        var templates = new ArrayList<DependencyDescriptor.FrameDependencyTemplate>();
        for (var spatial = 0; spatial <= spatialLayers; spatial++) {
            for (var temporal = 0; temporal <= temporalLayers; temporal++) {
                templates.add(new DependencyDescriptor.FrameDependencyTemplate(spatial, temporal,
                        indications(spatial, temporal, spatialLayers, temporalLayers, compact,
                                DependencyDescriptor.DecodeTargetIndication.REQUIRED), List.of(), List.of()));
            }
        }
        var decodeTargets = (spatialLayers + 1) * (compact ? 1 : temporalLayers + 1);
        return new DependencyDescriptor.TemplateStructure(0, decodeTargets, templates, 0, List.of(), List.of());
    }

    /// {@return the length of the largest descriptor this packetizer writes while attaching `structure`: every
    /// decode target indication custom and a three-nibble frame diff}
    private static int worstCaseLength(DependencyDescriptor.TemplateStructure structure) {
        var indications = new ArrayList<DependencyDescriptor.DecodeTargetIndication>();
        for (var target = 0; target < structure.decodeTargetCount(); target++) {
            indications.add(DependencyDescriptor.DecodeTargetIndication.SWITCH);
        }
        return new DependencyDescriptor(true, true, 0, 0, Optional.of(structure), OptionalLong.empty(), 0, 0,
                indications, List.of(4096), List.of()).encodedLength(structure);
    }

    /// {@return the indication of a frame of a layer for every decode target: `present` for the decode targets whose
    /// spatial and temporal layers are at least the frame's, `NOT_PRESENT` for the others}
    ///
    /// @param compact whether there is one decode target per spatial layer, at `temporalLayers`, rather than one per
    ///                layer pair
    private static List<DependencyDescriptor.DecodeTargetIndication> indications(
            int spatial, int temporal, int spatialLayers, int temporalLayers, boolean compact,
            DependencyDescriptor.DecodeTargetIndication present) {
        var result = new ArrayList<DependencyDescriptor.DecodeTargetIndication>();
        for (var targetSpatial = 0; targetSpatial <= spatialLayers; targetSpatial++) {
            for (var targetTemporal = compact ? temporalLayers : 0; targetTemporal <= temporalLayers;
                 targetTemporal++) {
                result.add(spatial <= targetSpatial && temporal <= targetTemporal ? present
                        : DependencyDescriptor.DecodeTargetIndication.NOT_PRESENT);
            }
        }
        return List.copyOf(result);
    }
}
