package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.rtp.RtpPacket;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Random;

/// An H.265 sender that interleaves the NAL units of several access units with decoding order numbers, as RFC 7798
/// allows when `sprop-max-don-diff` is above zero, and computes the de-packetization parameters its order needs.
public final class InterleavedH265 {
    /// A VPS, an SPS and a PPS, each with the ids that tie them together (all `0`) and little else.
    public static final byte[] VPS = {0x40, 0x01, 0x0C};
    public static final byte[] SPS = {0x42, 0x01, 0x01, 0x01, 0x60, 0x77, 0x77, 0x77, 0x77,
            0x77, 0x77, 0x77, 0x77, 0x77, 0x5D, (byte) 0x80};
    public static final byte[] PPS = {0x44, 0x01, (byte) 0xC1};

    /// One NAL unit of the stream.
    ///
    /// @param accessUnit the index of its access unit
    /// @param don        its decoding order number, unwrapped
    /// @param nal        the NAL unit, header included
    public record Unit(int accessUnit, long don, byte[] nal) {
    }

    private InterleavedH265() {
    }

    /// {@return an IDR slice naming picture parameter set `0`; `first` sets `first_slice_segment_in_pic_flag`}
    public static byte[] idr(boolean first, int tag) {
        return new byte[]{0x26, 0x01, (byte) (first ? 0xA0 : 0x20), (byte) tag, 0x22};
    }

    /// {@return a TRAIL_R slice; `first` sets `first_slice_segment_in_pic_flag`}
    public static byte[] trail(boolean first, int tag) {
        return new byte[]{0x02, 0x01, (byte) (first ? 0x80 : 0x00), (byte) tag, 0x33};
    }

    /// {@return the units of `count` access units in decoding order, the first an IDR picture with its parameter
    /// sets, each picture of `slices` slices, numbered from `firstDon`}
    public static List<Unit> stream(int count, int slices, long firstDon) {
        var units = new ArrayList<Unit>();
        var don = firstDon;
        for (var au = 0; au < count; au++) {
            if (au == 0) {
                units.add(new Unit(au, don++, VPS));
                units.add(new Unit(au, don++, SPS));
                units.add(new Unit(au, don++, PPS));
            }
            for (var slice = 0; slice < slices; slice++) {
                var tag = au * 16 + slice;
                units.add(new Unit(au, don++, au == 0 ? idr(slice == 0, tag) : trail(slice == 0, tag)));
            }
        }
        return units;
    }

    /// {@return `units` in a transmission order where each unit moves at most `window` places from its decoding
    /// position}
    public static List<Unit> shuffle(List<Unit> units, int window, Random random) {
        var out = new ArrayList<>(units);
        for (var index = 0; index < out.size(); index++) {
            var other = Math.min(out.size() - 1, index + random.nextInt(window + 1));
            var moved = out.remove(other);
            out.add(index, moved);
        }
        return out;
    }

    /// {@return the `sprop-max-don-diff` a transmission order needs: the largest DON difference between two units
    /// sent in the opposite of their decoding order}
    public static long maxDonDiff(List<Unit> order) {
        var max = 0L;
        for (var i = 0; i < order.size(); i++) {
            for (var j = i + 1; j < order.size(); j++) {
                if (order.get(i).don() > order.get(j).don()) {
                    max = Math.max(max, order.get(i).don() - order.get(j).don());
                }
            }
        }
        return max;
    }

    /// {@return the `sprop-depack-buf-nalus` a transmission order needs: the most units that precede a unit in
    /// transmission order and follow it in decoding order}
    public static int depackBufNalus(List<Unit> order) {
        var max = 0;
        for (var j = 0; j < order.size(); j++) {
            var count = 0;
            for (var i = 0; i < j; i++) {
                if (order.get(i).don() > order.get(j).don()) {
                    count++;
                }
            }
            max = Math.max(max, count);
        }
        return max;
    }

    /// {@return the format of a stream with the de-packetization parameters}
    public static H265Format format(long maxDonDiff, int depackBufNalus, long depackBufBytes) {
        var parameters = new java.util.HashMap<String, String>();
        parameters.put("sprop-max-don-diff", Long.toString(maxDonDiff));
        parameters.put("sprop-depack-buf-nalus", Integer.toString(depackBufNalus));
        if (depackBufBytes > 0) {
            parameters.put("sprop-depack-buf-bytes", Long.toString(depackBufBytes));
        }
        return new H265Format(Codec.h265().withFormatParameters(Map.copyOf(parameters)));
    }

    /// {@return single NAL unit packets with DONL, one per unit in transmission order, from `firstSequence`, the
    /// marker on the last packet of each access unit, timestamps 3000 apart per access unit}
    public static List<RtpPacket> packets(List<Unit> order, int firstSequence) {
        var lastOfUnit = new java.util.HashMap<Integer, Integer>();
        for (var index = 0; index < order.size(); index++) {
            lastOfUnit.put(order.get(index).accessUnit(), index);
        }
        var packets = new ArrayList<RtpPacket>();
        for (var index = 0; index < order.size(); index++) {
            var unit = order.get(index);
            packets.add(TestPackets.packet(98, lastOfUnit.get(unit.accessUnit()) == index,
                    (firstSequence + index) & 0xFFFF, 3000L * unit.accessUnit(),
                    ByteBuffer.wrap(withDonl(unit.nal(), (int) unit.don()))));
        }
        return packets;
    }

    /// {@return a single NAL unit packet payload with a DONL field}
    public static byte[] withDonl(byte[] nal, int don) {
        var out = new ByteArrayOutputStream();
        out.write(nal[0]);
        out.write(nal[1]);
        out.write(don >>> 8 & 0xFF);
        out.write(don & 0xFF);
        out.write(nal, 2, nal.length - 2);
        return out.toByteArray();
    }

    /// {@return the Annex B byte stream of the units of one access unit, in decoding order}
    public static byte[] annexB(List<Unit> units, int accessUnit) {
        var out = new ByteArrayOutputStream();
        for (var unit : units) {
            if (unit.accessUnit() == accessUnit) {
                out.writeBytes(new byte[]{0, 0, 0, 1});
                out.writeBytes(unit.nal());
            }
        }
        return out.toByteArray();
    }
}
