package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

/// The packetizer of the NAL-unit formats, H.264 and H.265: a frame is an Annex B access unit, each NAL unit goes
/// into a packet of its own, several small ones into an aggregation packet, a large one into fragmentation units.
///
/// Before a random access picture whose access unit lacks a parameter set its slices name, the packetizer inserts the
/// last one of that type and id it saw (or the one the format parameters declared), so a receiver that joins at the
/// key frame can decode it.
///
/// NAL units of the unspecified types the payload format reuses as packet types (H.264 `24` to `29`, H.265 `48` to
/// `63`, such as the Dolby Vision RPU and enhancement layer units) are dropped: a packet carrying one would be read
/// back as an aggregation or fragmentation packet, and a decoder never takes them.
abstract sealed class NalPacketizer implements Packetizer permits H264Packetizer, H265Packetizer {
    /// The largest payload.
    final int maxPayloadSize;

    /// Whether aggregation and fragmentation packets may be used.
    private final boolean nonInterleaved;

    /// The parameter sets of the stream.
    private final NalParameterSets parameterSets;

    /// Creates a packetizer.
    ///
    /// @param config         the settings
    /// @param nonInterleaved whether aggregation and fragmentation are allowed
    /// @param syntax         the syntax of the codec
    /// @param initialSets    the parameter sets the format parameters declare
    NalPacketizer(PacketizerConfig config, boolean nonInterleaved, NalSyntax syntax, List<ByteBuffer> initialSets) {
        this.maxPayloadSize = config.maxPayloadSize();
        this.nonInterleaved = nonInterleaved;
        this.parameterSets = new NalParameterSets(syntax);
        for (var set : initialSets) {
            if (set.remaining() >= headerSize() && parameterSets.isParameterSet(type(set))) {
                parameterSets.remember(set, type(set));
            }
        }
    }

    /// {@return the NAL unit type of a NAL unit}
    abstract int type(ByteBuffer nal);

    /// {@return whether a NAL unit type is one the payload format reuses as a packet type, which a packet cannot carry}
    abstract boolean isPayloadStructure(int type);

    /// {@return whether a NAL unit type is a random access picture's slice}
    abstract boolean isRandomAccess(int type);

    /// {@return the header size of the NAL units}
    abstract int headerSize();

    /// {@return an aggregation packet holding several NAL units}
    abstract ByteBuffer aggregate(List<ByteBuffer> nals);

    /// Splits one NAL unit too large for a packet into fragmentation units, each a header the packetizer writes and
    /// a body that is a slice of the NAL unit.
    ///
    /// @param headers receives the fragmentation unit headers
    /// @param bodies  receives the bodies, in step with `headers`
    abstract void fragment(ByteBuffer nal, List<ByteBuffer> headers, List<ByteBuffer> bodies);

    @Override
    public final List<PacketizedPayload> packetize(EncodedFrame frame) {
        Payloads.checkKind(frame, MediaKind.VIDEO);
        var nals = new ArrayList<>(NalUnits.splitAnnexB(frame.data()));
        for (var nal : nals) {
            if (nal.remaining() < headerSize()) {
                throw new IllegalArgumentException("NAL unit shorter than its header");
            }
        }
        for (var i = nals.size() - 1; i >= 0; i--) {
            if (isPayloadStructure(type(nals.get(i)))) {
                nals.remove(i);
            }
        }
        if (nals.isEmpty()) {
            throw new IllegalArgumentException("access unit holds only NAL units of types the payload format reuses");
        }
        insertParameterSets(nals);
        var payloads = new ArrayList<ByteBuffer>();
        // In step with `payloads`: the fragmentation unit header of a fragment, `null` for a whole payload
        var headers = new ArrayList<ByteBuffer>();
        var i = 0;
        while (i < nals.size()) {
            var nal = nals.get(i);
            if (nal.remaining() > maxPayloadSize) {
                if (!nonInterleaved) {
                    throw new IllegalArgumentException("NAL unit of " + nal.remaining()
                            + " bytes exceeds the payload size in single NAL unit mode");
                }
                fragment(nal, headers, payloads);
                i++;
                continue;
            }
            var size = headerSize();
            var j = i;
            // The NAL unit size field of an aggregation packet has 16 bits, so a larger unit is never aggregated
            while (nonInterleaved && j < nals.size() && nals.get(j).remaining() <= 0xFFFF
                    && size + 2 + nals.get(j).remaining() <= maxPayloadSize) {
                size += 2 + nals.get(j).remaining();
                j++;
            }
            if (j - i >= 2) {
                payloads.add(aggregate(nals.subList(i, j)));
                i = j;
            } else {
                payloads.add(nal);
                i++;
            }
            headers.add(null);
        }
        var result = new ArrayList<PacketizedPayload>(payloads.size());
        for (var k = 0; k < payloads.size(); k++) {
            var header = headers.get(k);
            var marker = k == payloads.size() - 1;
            result.add(header == null ? PacketizedPayload.of(payloads.get(k), marker)
                    : PacketizedPayload.of(header, payloads.get(k), marker));
        }
        return List.copyOf(result);
    }

    /// Remembers the parameter sets of the access unit, and inserts the missing ones its random access slices name
    /// before its first random access slice, each before the first carried parameter set that may name it.
    private void insertParameterSets(List<ByteBuffer> nals) {
        var present = new NalParameterSets.AccessUnitSets();
        var slices = new ArrayList<ByteBuffer>();
        var firstRandomAccess = -1;
        for (var i = 0; i < nals.size(); i++) {
            var nal = nals.get(i);
            var type = type(nal);
            if (parameterSets.isParameterSet(type)) {
                var set = parameterSets.remember(nal, type);
                if (set != null && firstRandomAccess < 0) {
                    present.add(set);
                }
            } else if (isRandomAccess(type)) {
                if (firstRandomAccess < 0) {
                    firstRandomAccess = i;
                }
                slices.add(nal);
            }
        }
        if (firstRandomAccess >= 0) {
            for (var set : parameterSets.resolve(present, slices).missing()) {
                // A set goes before the first carried set that may name it, which is parsed against it
                var order = parameterSets.order(type(set));
                var at = firstRandomAccess;
                for (var index = 0; index < firstRandomAccess; index++) {
                    if (parameterSets.order(type(nals.get(index))) > order) {
                        at = index;
                        break;
                    }
                }
                nals.add(at, set);
                firstRandomAccess++;
            }
        }
    }
}
