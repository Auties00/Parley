package com.github.auties00.parley.rtp;

import com.code_intelligence.jazzer.junit.FuzzTest;
import com.github.auties00.parley.fuzz.Fuzz;
import com.github.auties00.parley.fuzz.FuzzBytes;
import com.github.auties00.parley.fuzz.FuzzSeeds;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/// The fuzz target of the RTP packet parser, checked against a reading of RFC 3550 section 5.1 and RFC 8285 written
/// here, independently of Parley (`tools/fuzz/README.md`).
class RtpFuzzTargets {
    /// The first byte chooses the layout of header extensions: the RFC 8285 profiles only, or those plus the aliases
    /// `0xABAC` for one-byte elements and `0x555X` for two-byte elements.
    /// The rest is one packet. Parley must accept exactly the packets the RFC reading accepts, and read the same
    /// header fields, CSRCs, payload, padding and extension elements from them.
    @FuzzTest
    void packet(byte[] data) throws Exception {
        var run = Fuzz.start();
        var input = FuzzBytes.of(data);
        var aliased = input.u8() % 2 == 1;
        var bytes = input.rest();
        var layout = aliased ? ExtensionLayout.RFC8285.withOneByteProfile(0xABAC).withTwoByteProfile(0x5550)
                : ExtensionLayout.RFC8285;
        var expected = Rfc3550.read(bytes, aliased ? 0xABAC : -1, aliased ? 0x5550 : -1);
        var parsed = run.value("parse", RtpFormatException.class, () -> RtpPacket.parse(ByteBuffer.wrap(bytes), layout));
        if (parsed.isEmpty()) {
            run.require(expected.error() != null, () -> "rejected a packet RFC 3550 and RFC 8285 accept: "
                    + run.rejections());
            return;
        }
        var packet = parsed.get();
        run.require(expected.error() == null, () -> "accepted a packet RFC 3550 and RFC 8285 reject: "
                + expected.error());
        run.require(packet.payloadType() == expected.payloadType(), () -> "payload type " + packet.payloadType()
                + ", RFC 3550 reads " + expected.payloadType());
        run.require(packet.marker() == expected.marker(), () -> "marker " + packet.marker());
        run.require(packet.sequence() == expected.sequence(), () -> "sequence " + packet.sequence() + ", RFC 3550"
                + " reads " + expected.sequence());
        run.require(packet.timestamp() == expected.timestamp(), () -> "timestamp " + packet.timestamp());
        run.require(packet.ssrc() == expected.ssrc(), () -> "SSRC " + packet.ssrc());
        run.require(packet.csrcs().equals(expected.csrcs()), () -> "CSRCs " + packet.csrcs() + ", RFC 3550 reads "
                + expected.csrcs());
        run.require(packet.headerLength() == expected.headerLength(), () -> "header length " + packet.headerLength()
                + ", RFC 3550 reads " + expected.headerLength());
        run.require(packet.paddingLength() == expected.padding(), () -> "padding " + packet.paddingLength()
                + ", RFC 3550 reads " + expected.padding());
        var payload = new byte[packet.payloadLength()];
        packet.payload().duplicate().get(payload);
        run.require(Arrays.equals(payload, 0, payload.length, bytes, expected.headerLength(),
                        bytes.length - expected.padding()),
                () -> "a payload of " + payload.length + " bytes that is not the bytes between the header and the"
                        + " padding");
        run.require(packet.hasExtension() == expected.extension(), () -> "extension flag " + packet.hasExtension());
        if (expected.extension()) {
            run.require(packet.extensionProfile() == expected.profile(), () -> "extension profile 0x"
                    + Integer.toHexString(packet.extensionProfile()));
        }
        var ids = new ArrayList<Integer>();
        for (var i = 0; i < packet.extensionCount(); i++) {
            ids.add(packet.extensionId(i));
        }
        run.require(ids.equals(expected.elementIds()), () -> "extension elements " + ids + ", RFC 8285 reads "
                + expected.elementIds());
        for (var i = 0; i < packet.extensionCount(); i++) {
            var value = packet.extensionValue(i);
            var read = new byte[value.remaining()];
            value.duplicate().get(read);
            var index = i;
            run.require(Arrays.equals(read, expected.elementValues().get(i)), () -> "the value of extension element "
                    + index + " (id " + ids.get(index) + ") is not the one RFC 8285 reads");
        }
        run.output("RtpPacket");
        if (!ids.isEmpty()) {
            run.output(expected.twoByte() ? "TwoByteExtension" : "OneByteExtension");
        }
        packet.copy();
    }

    /// A reading of an RTP packet from RFC 3550 section 5.1 and its header extension from RFC 8285, which owes nothing
    /// to Parley's parser: `error` names the rule a rejected packet breaks.
    record Rfc3550(String error, int payloadType, boolean marker, int sequence, long timestamp, long ssrc,
                   List<Long> csrcs, int headerLength, int padding, boolean extension, int profile, boolean twoByte,
                   List<Integer> elementIds, List<byte[]> elementValues) {
        static Rfc3550 rejected(String error) {
            return new Rfc3550(error, 0, false, 0, 0, 0, List.of(), 0, 0, false, 0, false, List.of(), List.of());
        }

        /// Reads a packet; `oneByteAlias` is a profile read like `0xBEDE` and `twoByteAlias` one read like `0x100X`,
        /// its low four bits ignored as those of `0x100X` are, or `-1`.
        static Rfc3550 read(byte[] p, int oneByteAlias, int twoByteAlias) {
            if (p.length < 12) {
                return rejected("shorter than the 12-byte fixed header");
            }
            if ((p[0] & 0xC0) != 0x80) {
                return rejected("version is not 2");
            }
            var hasPadding = (p[0] & 0x20) != 0;
            var hasExtension = (p[0] & 0x10) != 0;
            var cc = p[0] & 0x0F;
            var header = 12 + 4 * cc;
            if (header > p.length) {
                return rejected("the CSRC list overruns the packet");
            }
            var csrcs = new ArrayList<Long>();
            for (var i = 0; i < cc; i++) {
                csrcs.add(u32(p, 12 + 4 * i));
            }
            var profile = 0;
            var twoByte = false;
            var ids = new ArrayList<Integer>();
            var values = new ArrayList<byte[]>();
            if (hasExtension) {
                if (header + 4 > p.length) {
                    return rejected("the extension header overruns the packet");
                }
                profile = u16(p, header);
                var words = u16(p, header + 2);
                var start = header + 4;
                var end = start + 4 * words;
                if (end > p.length) {
                    return rejected("the header extension overruns the packet");
                }
                header = end;
                var oneByte = profile == 0xBEDE || profile == oneByteAlias;
                twoByte = !oneByte && ((profile & 0xFFF0) == 0x1000
                        || twoByteAlias >= 0 && (profile | 0xF) == (twoByteAlias | 0xF));
                if (oneByte) {
                    // RFC 8285 section 4.2: a padding byte has the value 0; ID 15 ends the processing of the block,
                    // and so does ID 0 with a length, which is neither padding nor an element
                    for (var at = start; at < end; ) {
                        var id = (p[at] & 0xF0) >>> 4;
                        var length = (p[at] & 0x0F) + 1;
                        if (p[at] == 0) {
                            at++;
                            continue;
                        }
                        if (id == 15 || id == 0) {
                            break;
                        }
                        if (at + 1 + length > end) {
                            return rejected("a one-byte element overruns the extension");
                        }
                        ids.add(id);
                        values.add(Arrays.copyOfRange(p, at + 1, at + 1 + length));
                        at += 1 + length;
                    }
                } else if (twoByte) {
                    // RFC 8285 section 4.3: an ID of 0 is a padding byte
                    for (var at = start; at < end; ) {
                        var id = p[at] & 0xFF;
                        if (id == 0) {
                            at++;
                            continue;
                        }
                        if (at + 2 > end) {
                            return rejected("a two-byte element header overruns the extension");
                        }
                        var length = p[at + 1] & 0xFF;
                        if (at + 2 + length > end) {
                            return rejected("a two-byte element overruns the extension");
                        }
                        ids.add(id);
                        values.add(Arrays.copyOfRange(p, at + 2, at + 2 + length));
                        at += 2 + length;
                    }
                }
            }
            var padding = 0;
            if (hasPadding) {
                // RFC 3550 section 5.1: the last octet counts the padding octets, itself included
                if (p.length == header) {
                    return rejected("padding without a padding count");
                }
                padding = p[p.length - 1] & 0xFF;
                if (padding == 0) {
                    return rejected("a padding count of 0, which counts no octet though it is one");
                }
                if (header + padding > p.length) {
                    return rejected("the padding overruns the payload");
                }
            }
            return new Rfc3550(null, p[1] & 0x7F, (p[1] & 0x80) != 0, u16(p, 2), u32(p, 4), u32(p, 8), csrcs,
                    header, padding, hasExtension, profile, twoByte, ids, values);
        }

        private static int u16(byte[] p, int at) {
            return (p[at] & 0xFF) << 8 | p[at + 1] & 0xFF;
        }

        private static long u32(byte[] p, int at) {
            return (long) u16(p, at) << 16 | u16(p, at + 2);
        }
    }


    /// {@return the seeds: packets laid out by RFC 3550 section 5.1, with CSRCs and padding, and with the one-byte and
    /// two-byte header extensions of RFC 8285 sections 4.2 and 4.3}
    static FuzzSeeds seeds() {
        return new FuzzSeeds()
                // V=2, PT 96, sequence 0x1234, timestamp 0x00010000, SSRC 0xdeadbeef, four payload bytes
                .add("packet", "valid-RtpPacket.bin", FuzzSeeds.hex("00 8060 1234 00010000 deadbeef 01020304"))
                // CC=2 and P=1: two CSRCs, three payload bytes, two bytes of padding counted by the last
                .add("packet", "valid-RtpPacket-csrc-padding.bin",
                        FuzzSeeds.hex("00 a2e0 0001 00000001 00000002 11111111 22222222 aabbcc 0002"))
                // X=1, profile 0xBEDE, one word: element id 1 of one byte, then padding
                .add("packet", "valid-OneByteExtension.bin",
                        FuzzSeeds.hex("00 9060 0002 00000002 00000003 bede 0001 10ff 0000 05060708"))
                // X=1, profile 0x1000, one word: element id 3 of two bytes
                .add("packet", "valid-TwoByteExtension.bin",
                        FuzzSeeds.hex("00 9060 0003 00000003 00000004 1000 0001 0302 abcd 09"))
                // the aliased one-byte profile 0xABAC of the second layout
                .add("packet", "aliased-one-byte.bin",
                        FuzzSeeds.hex("01 9060 0004 00000004 00000005 abac 0001 20ab 0000 00"))
                // an element id 15, which ends the processing of the block (RFC 8285 section 4.2)
                .add("packet", "one-byte-id-15.bin",
                        FuzzSeeds.hex("00 9060 0005 00000005 00000006 bede 0002 10ff f0aa 0000 0000 01"))
                // a byte of ID 0 with a length, which is no padding byte: the block ends there (found by fuzzing)
                .add("packet", "one-byte-id-0-with-length.bin",
                        FuzzSeeds.hex("00 9060 0005 00000005 00000006 bede 0002 10ff 0000 0004 1000 f0aa 0000 0000 0141"))
                .add("packet", "version-1.bin", FuzzSeeds.hex("00 4060 0006 00000006 00000007"));
    }
}
