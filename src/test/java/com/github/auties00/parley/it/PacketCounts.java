package com.github.auties00.parley.it;

import com.github.auties00.parley.payload.PacketizedPayload;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Bounds the number of packets a packetizer cuts a frame into by the fewest its payload format allows at the payload
/// size it was given, so a packetizer that sends a frame in more packets than it needs fails even when every packet is
/// valid and the frame decodes.
///
/// Each bound is computed from the format's own layout, read from the packets' bytes: the VP8 payload descriptor
/// (RFC 7741 section 4.2), the VP9 payload descriptor (RFC 9628 section 4.2), the FU-A indicator and header (RFC 6184
/// section 5.8), the AV1 aggregation header and OBU element lengths (AV1 RTP section 4).
final class PacketCounts {
    /// The RTP packet type of an H.264 FU-A packet (RFC 6184 section 5.2).
    private static final int FU_A = 28;

    private PacketCounts() {
    }

    /// {@return the bytes of a payload}
    static byte[] bytes(PacketizedPayload payload) {
        var bytes = new byte[payload.length()];
        payload.payload().get(bytes);
        return bytes;
    }

    /// {@return the length of the VP8 payload descriptor at the start of a packet (RFC 7741 section 4.2)}
    static int vp8DescriptorLength(byte[] packet) {
        var length = 1;
        if ((packet[0] & 0x80) == 0) {
            return length;
        }
        var control = packet[length++] & 0xFF;
        if ((control & 0x80) != 0) {
            length += (packet[length] & 0x80) != 0 ? 2 : 1;
        }
        if ((control & 0x40) != 0) {
            length++;
        }
        if ((control & 0x30) != 0) {
            length++;
        }
        return length;
    }

    /// Checks that a VP8 frame of `frameLength` bytes went out in no more packets than the fewest that carry it at
    /// `maxPayloadSize`: every packet but the last full but for its payload descriptor.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc7741.html#section-4.2 RFC 7741 section 4.2: VP8 Payload Descriptor
    static void checkVp8(List<byte[]> packets, int frameLength, int maxPayloadSize, String what) {
        var descriptor = 0;
        for (var packet : packets) {
            descriptor = Math.max(descriptor, vp8DescriptorLength(packet));
        }
        var fewest = ceilDiv(frameLength, maxPayloadSize - descriptor);
        assertTrue(packets.size() <= fewest, what + ": " + frameLength + " bytes went out in " + packets.size()
                + " packets, where " + fewest + " of " + maxPayloadSize + " bytes with a " + descriptor
                + "-byte descriptor carry them");
    }

    /// {@return the length of the VP9 payload descriptor at the start of a packet (RFC 9628 section 4.2), the
    /// scalability structure included}
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc9628.html#section-4.2 RFC 9628 section 4.2: VP9 Payload Descriptor
    static int vp9DescriptorLength(byte[] packet) {
        var flags = packet[0] & 0xFF;
        var length = 1;
        if ((flags & 0x80) != 0) {
            length += (packet[length] & 0x80) != 0 ? 2 : 1;
        }
        var flexible = (flags & 0x10) != 0;
        if ((flags & 0x20) != 0) {
            length += flexible ? 1 : 2;
        }
        if (flexible && (flags & 0x40) != 0) {
            for (var more = true; more; length++) {
                more = (packet[length] & 0x01) != 0;
            }
        }
        if ((flags & 0x02) != 0) {
            var structure = packet[length++] & 0xFF;
            var spatialLayers = (structure >>> 5) + 1;
            if ((structure & 0x10) != 0) {
                length += 4 * spatialLayers;
            }
            if ((structure & 0x08) != 0) {
                var pictures = packet[length++] & 0xFF;
                for (var picture = 0; picture < pictures; picture++) {
                    var references = (packet[length++] & 0x0C) >>> 2;
                    length += references;
                }
            }
        }
        return length;
    }

    /// Checks that a VP9 frame of `frameLength` bytes went out in no more packets than the fewest that carry it at
    /// `maxPayloadSize` with the longest payload descriptor its packets carry.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc9628.html#section-4.2 RFC 9628 section 4.2: VP9 Payload Descriptor
    static void checkVp9(List<byte[]> packets, int frameLength, int maxPayloadSize, String what) {
        var descriptor = 0;
        for (var packet : packets) {
            descriptor = Math.max(descriptor, vp9DescriptorLength(packet));
        }
        var fewest = ceilDiv(frameLength, maxPayloadSize - descriptor);
        assertTrue(packets.size() <= fewest, what + ": " + frameLength + " bytes went out in " + packets.size()
                + " packets, where " + fewest + " of " + maxPayloadSize + " bytes with a " + descriptor
                + "-byte descriptor carry them");
    }

    /// Checks the fragmentation of an H.264 access unit into `packets` (RFC 6184 section 5.8): a NAL unit
    /// that fits one packet is never fragmented, and one that does not goes out in the fewest FU-A packets, each
    /// carrying `maxPayloadSize` bytes but for its two-byte FU indicator and header.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc6184.html#section-5.8 RFC 6184 section 5.8: Fragmentation Units (FUs)
    static void checkH264(List<byte[]> packets, int maxPayloadSize, String what) {
        var fragments = 0;
        var nalLength = 0;
        for (var packet : packets) {
            if ((packet[0] & 0x1F) != FU_A) {
                continue;
            }
            var start = (packet[1] & 0x80) != 0;
            var end = (packet[1] & 0x40) != 0;
            if (start) {
                fragments = 0;
                nalLength = 1;
            }
            fragments++;
            nalLength += packet.length - 2;
            if (end) {
                assertTrue(nalLength > maxPayloadSize, what + ": a NAL unit of " + nalLength + " bytes, which fits a"
                        + " single NAL unit packet of " + maxPayloadSize + " bytes, was fragmented");
                var fewest = ceilDiv(nalLength - 1, maxPayloadSize - 2);
                assertTrue(fragments <= fewest, what + ": a NAL unit of " + nalLength + " bytes went out in "
                        + fragments + " FU-A packets, where " + fewest + " of " + maxPayloadSize + " bytes carry it");
            }
        }
    }

    /// Checks that an AV1 temporal unit whose OBU elements (without the temporal delimiter, tile list and padding
    /// OBUs, which the payload format drops) are `elements` went out in no more packets than a packing that fills
    /// every packet but the last allows: each packet holds the one-byte aggregation header, and each piece of an
    /// element in it a length field of at most two bytes, so with `E` bytes of elements, `n` elements and a payload of
    /// `S` bytes no more than `1 + (E + 2n) / (S - 5)` packets are needed.
    ///
    /// @spec https://aomediacodec.github.io/av1-rtp-spec/#44-av1-aggregation-header RTP Payload Format For AV1 section 4.4: AV1 Aggregation Header
    static void checkAv1(List<byte[]> packets, List<byte[]> elements, int maxPayloadSize, String what) {
        assertTrue(maxPayloadSize < 1 << 14, "a payload size whose lengths need at most two bytes");
        var total = 0L;
        for (var element : elements) {
            total += element.length;
        }
        var most = 1 + (total + 2L * elements.size()) / (maxPayloadSize - 5);
        assertTrue(packets.size() <= most, what + ": " + elements.size() + " OBU elements of " + total
                + " bytes went out in " + packets.size() + " packets, where " + most + " of " + maxPayloadSize
                + " bytes carry them");
    }

    private static long ceilDiv(long dividend, long divisor) {
        return (dividend + divisor - 1) / divisor;
    }
}
