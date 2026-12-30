package com.github.auties00.parley.rtp.rtcp;

import com.code_intelligence.jazzer.junit.FuzzTest;
import com.github.auties00.parley.fuzz.Fuzz;
import com.github.auties00.parley.fuzz.FuzzSeeds;

import java.nio.ByteBuffer;
import java.util.List;

/// The fuzz target of the RTCP compound parser, which reaches the parser of every packet type Parley models
/// (`tools/fuzz/README.md`).
class RtcpFuzzTargets {
    /// Parses one compound (or reduced-size) RTCP packet. A compound Parley accepts must be one RFC 3550 section 6.4
    /// accepts too (every packet version 2, every length within the compound, no trailing bytes), and give one
    /// packet per header. The fields of every packet the receive path acts on are read again, independently, from
    /// the RFC that defines it, and must equal what Parley parsed: SR and RR (RFC 3550 sections 6.4.1, 6.4.2), SDES
    /// (6.5), BYE (6.6), the generic NACK (RFC 4585 section 6.2.1), PLI (6.3.1), FIR (RFC 5104 section 4.3.1) and REMB
    /// (draft-alvestrand-rmcat-remb-03 section 2.2).
    @FuzzTest
    void compound(byte[] data) throws Exception {
        var run = Fuzz.start();
        var parsed = run.value("parse", RtcpFormatException.class,
                () -> RtcpPacket.parseCompound(ByteBuffer.wrap(data)));
        if (parsed.isEmpty()) {
            return;
        }
        var headers = 0;
        var at = 0;
        String error = data.length == 0 ? "an empty compound" : null;
        while (error == null && at < data.length) {
            if (data.length - at < 4) {
                error = "trailing bytes shorter than a header";
            } else if ((data[at] & 0xC0) != 0x80) {
                error = "a packet whose version is not 2";
            } else {
                var length = 4 * (((data[at + 2] & 0xFF) << 8 | data[at + 3] & 0xFF) + 1);
                if (at + length > data.length) {
                    error = "a packet whose length overruns the compound";
                } else {
                    headers++;
                    at += length;
                }
            }
        }
        var rule = error;
        run.require(rule == null, () -> "accepted " + rule + " (RFC 3550 section 6.4)");
        var count = headers;
        run.require(parsed.get().size() == count, () -> parsed.get().size() + " packets for " + count
                + " headers");
        var start = 0;
        for (var packet : parsed.get()) {
            var offset = start;
            start += 4 * (((data[offset + 2] & 0xFF) << 8 | data[offset + 3] & 0xFF) + 1);
            var end = bodyEnd(run, data, offset);
            switch (packet) {
                case SenderReport report -> checkSenderReport(run, data, offset, report);
                case ReceiverReport report -> checkReceiverReport(run, data, offset, report);
                case Nack nack -> checkNack(run, data, offset, end, nack);
                case PictureLossIndication pli -> checkPli(run, data, offset, end, pli);
                case FullIntraRequest fir -> checkFir(run, data, offset, end, fir);
                case SourceDescription sdes -> checkSdes(run, data, offset, end, sdes);
                case Bye bye -> checkBye(run, data, offset, end, bye);
                case Remb remb -> checkRemb(run, data, offset, end, remb);
                default -> {
                }
            }
            run.output(packet.getClass().getSimpleName());
            packet.toString();
        }
    }


    /// Requires a sender report to hold the fixed fields of RFC 3550 section 6.4.1 at their offsets: the report count
    /// in the first byte, the sender's SSRC, the 64-bit NTP timestamp, the RTP timestamp, the packet and octet
    /// counts, then the reception report blocks.
    private static void checkSenderReport(com.github.auties00.parley.fuzz.FuzzRun run, byte[] data, int at,
                                          SenderReport report) {
        var count = data[at] & 0x1F;
        run.require(report.ssrc() == u32(data, at + 4), () -> "SR SSRC " + report.ssrc());
        run.require(report.ntpTimestamp() == (u32(data, at + 8) << 32 | u32(data, at + 12)),
                () -> "SR NTP timestamp " + Long.toHexString(report.ntpTimestamp()));
        run.require(report.rtpTimestamp() == u32(data, at + 16), () -> "SR RTP timestamp " + report.rtpTimestamp());
        run.require(report.packetCount() == u32(data, at + 20), () -> "SR packet count " + report.packetCount());
        run.require(report.octetCount() == u32(data, at + 24), () -> "SR octet count " + report.octetCount());
        checkBlocks(run, data, at + 28, count, report.reports(), "SR");
    }

    /// Requires a receiver report to hold the fixed fields of RFC 3550 section 6.4.2: the report count, the SSRC of
    /// the packet's sender, then the reception report blocks.
    private static void checkReceiverReport(com.github.auties00.parley.fuzz.FuzzRun run, byte[] data, int at,
                                            ReceiverReport report) {
        var count = data[at] & 0x1F;
        run.require(report.ssrc() == u32(data, at + 4), () -> "RR SSRC " + report.ssrc());
        checkBlocks(run, data, at + 8, count, report.reports(), "RR");
    }

    /// Requires the reception report blocks of RFC 3550 section 6.4.1: SSRC, fraction lost (8 bits), cumulative
    /// lost (signed 24 bits), extended highest sequence, jitter, LSR and DLSR, 24 bytes each.
    private static void checkBlocks(com.github.auties00.parley.fuzz.FuzzRun run, byte[] data, int at, int count,
                                    List<ReceptionReport> blocks, String kind) {
        run.require(blocks.size() == count, () -> kind + " with " + blocks.size() + " blocks for a count of " + count);
        for (var index = 0; index < Math.min(count, blocks.size()); index++) {
            var offset = at + 24 * index;
            var block = blocks.get(index);
            var lost = (data[offset + 5] & 0xFF) << 16 | (data[offset + 6] & 0xFF) << 8 | data[offset + 7] & 0xFF;
            var signedLost = (lost & 0x800000) != 0 ? lost - 0x1000000 : lost;
            var expected = new ReceptionReport(u32(data, offset), data[offset + 4] & 0xFF, signedLost,
                    u32(data, offset + 8), u32(data, offset + 12), u32(data, offset + 16), u32(data, offset + 20));
            var position = index;
            run.require(block.equals(expected), () -> kind + " block " + position + " " + block + ", RFC 3550 reads "
                    + expected);
        }
    }

    /// {@return the end of the packet at `at` without its padding: when the P bit is set, the last byte counts the
    /// padding, itself included (RFC 3550 section 6.4.1), so it is at least one and leaves the header whole}
    private static int bodyEnd(com.github.auties00.parley.fuzz.FuzzRun run, byte[] data, int at) {
        var end = at + 4 * (((data[at + 2] & 0xFF) << 8 | data[at + 3] & 0xFF) + 1);
        if ((data[at] & 0x20) == 0) {
            return end;
        }
        var padding = data[end - 1] & 0xFF;
        run.require(padding >= 1 && padding <= end - at - 4, () -> "accepted a padding count of " + padding
                + " in a packet of " + (end - at) + " bytes (RFC 3550 section 6.4.1: it counts itself, after the"
                + " header)");
        return end - padding;
    }

    /// Requires a generic NACK to name exactly the packets of its FCI entries: each a 16-bit packet id and a 16-bit
    /// bitmask whose bit `i` (least significant first) names the packet id plus `i + 1` (RFC 4585 section 6.2.1),
    /// after the SSRCs of the sender and of the media source.
    private static void checkNack(com.github.auties00.parley.fuzz.FuzzRun run, byte[] data, int at, int end,
                                  Nack nack) {
        run.require(nack.senderSsrc() == u32(data, at + 4) && nack.mediaSsrc() == u32(data, at + 8),
                () -> "NACK SSRCs " + nack.senderSsrc() + " and " + nack.mediaSsrc());
        var expected = new java.util.TreeSet<Integer>();
        for (var entry = at + 12; entry + 4 <= end; entry += 4) {
            var pid = (data[entry] & 0xFF) << 8 | data[entry + 1] & 0xFF;
            var blp = (data[entry + 2] & 0xFF) << 8 | data[entry + 3] & 0xFF;
            expected.add(pid);
            for (var bit = 0; bit < 16; bit++) {
                if ((blp >>> bit & 1) == 1) {
                    expected.add((pid + bit + 1) & 0xFFFF);
                }
            }
        }
        var named = new java.util.TreeSet<>(nack.sequences());
        run.require(named.equals(expected), () -> "NACK names " + named + ", RFC 4585 section 6.2.1 reads " + expected);
    }

    /// Requires a PLI to hold the SSRCs of the sender and of the media source (RFC 4585 section 6.3.1).
    private static void checkPli(com.github.auties00.parley.fuzz.FuzzRun run, byte[] data, int at, int end,
                                 PictureLossIndication pli) {
        run.require(pli.senderSsrc() == u32(data, at + 4) && pli.mediaSsrc() == u32(data, at + 8),
                () -> "PLI SSRCs " + pli.senderSsrc() + " and " + pli.mediaSsrc() + ", RFC 4585 reads "
                        + u32(data, at + 4) + " and " + u32(data, at + 8));
    }

    /// Requires a FIR to hold the sender's SSRC and one entry per 8 bytes of FCI, each the SSRC of the media sender
    /// asked for a decoder refresh and an 8-bit command sequence number (RFC 5104 section 4.3.1.1).
    private static void checkFir(com.github.auties00.parley.fuzz.FuzzRun run, byte[] data, int at, int end,
                                 FullIntraRequest fir) {
        run.require(fir.senderSsrc() == u32(data, at + 4), () -> "FIR sender SSRC " + fir.senderSsrc());
        var expected = new java.util.ArrayList<FullIntraRequest.Entry>();
        for (var entry = at + 12; entry + 8 <= end; entry += 8) {
            expected.add(new FullIntraRequest.Entry(u32(data, entry), data[entry + 4] & 0xFF));
        }
        run.require(fir.entries().equals(expected), () -> "FIR entries " + fir.entries() + ", RFC 5104 reads "
                + expected);
    }

    /// Requires an SDES to hold the chunks its source count names, each an SSRC and items of an 8-bit type, an 8-bit
    /// length and that many octets of UTF-8 text, ended by a null item and padded to a 32-bit boundary
    /// (RFC 3550 section 6.5).
    private static void checkSdes(com.github.auties00.parley.fuzz.FuzzRun run, byte[] data, int at, int end,
                                  SourceDescription sdes) {
        var count = data[at] & 0x1F;
        run.require(sdes.chunks().size() == count, () -> "SDES of " + sdes.chunks().size() + " chunks for a source "
                + "count of " + count);
        var chunk = at + 4;
        for (var index = 0; index < Math.min(count, sdes.chunks().size()); index++) {
            var parsed = sdes.chunks().get(index);
            var position = index;
            var start = chunk;
            run.require(start + 4 <= end && parsed.ssrc() == u32(data, start), () -> "SDES chunk " + position + " SSRC "
                    + parsed.ssrc());
            var items = new java.util.ArrayList<String>();
            var cursor = start + 4;
            while (cursor < end && data[cursor] != 0) {
                var type = data[cursor] & 0xFF;
                var length = cursor + 1 < end ? data[cursor + 1] & 0xFF : 0;
                var from = cursor + 2;
                if (from + length > end) {
                    break;
                }
                items.add(type + "=" + new String(data, from, length, java.nio.charset.StandardCharsets.UTF_8));
                cursor = from + length;
            }
            var read = new java.util.ArrayList<String>();
            for (var item : parsed.items()) {
                read.add(item.type() + "=" + item.value());
            }
            run.require(read.equals(items), () -> "SDES chunk " + position + " items " + read + ", RFC 3550 reads "
                    + items);
            chunk = start + ((cursor + 1 - start + 3) & ~3);
        }
    }

    /// Requires a BYE to hold the SSRCs its source count names and, when octets follow them, a reason of an 8-bit
    /// length and that many octets of UTF-8 text (RFC 3550 section 6.6).
    private static void checkBye(com.github.auties00.parley.fuzz.FuzzRun run, byte[] data, int at, int end, Bye bye) {
        var count = data[at] & 0x1F;
        var ssrcs = new java.util.ArrayList<Long>();
        for (var index = 0; index < count && at + 8 + 4 * index <= end; index++) {
            ssrcs.add(u32(data, at + 4 + 4 * index));
        }
        run.require(bye.ssrcs().equals(ssrcs), () -> "BYE SSRCs " + bye.ssrcs() + ", RFC 3550 reads " + ssrcs);
        var reasonAt = at + 4 + 4 * count;
        var expected = reasonAt < end && reasonAt + 1 + (data[reasonAt] & 0xFF) <= end
                ? java.util.Optional.of(new String(data, reasonAt + 1, data[reasonAt] & 0xFF,
                java.nio.charset.StandardCharsets.UTF_8))
                : java.util.Optional.<String>empty();
        run.require(reasonAt >= end || expected.isPresent(), () -> "accepted a BYE reason longer than its packet");
        run.require(bye.reason().equals(expected), () -> "BYE reason " + bye.reason() + ", RFC 3550 reads " + expected);
    }

    /// Requires a REMB to hold the sender's SSRC, the bitrate of its 6-bit exponent and 18-bit mantissa where it fits
    /// a `long`, and the SSRCs its 8-bit count names (draft-alvestrand-rmcat-remb-03 section 2.2).
    private static void checkRemb(com.github.auties00.parley.fuzz.FuzzRun run, byte[] data, int at, int end,
                                  Remb remb) {
        run.require(remb.senderSsrc() == u32(data, at + 4), () -> "REMB sender SSRC " + remb.senderSsrc());
        var count = data[at + 16] & 0xFF;
        var exponent = (data[at + 17] & 0xFF) >>> 2;
        var mantissa = (data[at + 17] & 0x03) << 16 | (data[at + 18] & 0xFF) << 8 | data[at + 19] & 0xFF;
        var bitrate = java.math.BigInteger.valueOf(mantissa).shiftLeft(exponent);
        if (bitrate.bitLength() < 63) {
            run.require(remb.bitrateBps() == bitrate.longValueExact(), () -> "REMB bitrate " + remb.bitrateBps()
                    + ", the draft reads " + bitrate);
        }
        var ssrcs = new java.util.ArrayList<Long>();
        for (var index = 0; index < count && at + 24 + 4 * index <= end; index++) {
            ssrcs.add(u32(data, at + 20 + 4 * index));
        }
        run.require(remb.ssrcs().equals(ssrcs), () -> "REMB SSRCs " + remb.ssrcs() + ", the draft reads " + ssrcs);
    }

    private static long u32(byte[] data, int at) {
        return ByteBuffer.wrap(data, at, 4).getInt() & 0xFFFF_FFFFL;
    }

    /// {@return the seeds: one packet of each type Parley models, laid out by RFC 3550 section 6.4 (SR, RR, SDES, BYE,
    /// APP), RFC 3611 section 4.4 (XR), RFC 4585 section 6 (NACK, PLI), RFC 5104 section 4.3.1 (FIR) and the REMB
    /// draft, plus a compound of an SR and an SDES; the transport-wide and RFC 8888 feedback are written by Parley}
    static FuzzSeeds seeds() {
        var block = "00000002 00 000001 00000010 00000020 00000030 00000040";
        var sr = FuzzSeeds.hex("81c8000c 00000001 aaaaaaaa bbbbbbbb 00001000 00000010 00000400 " + block);
        var sdes = FuzzSeeds.hex("81ca0003 00000001 0104 61626364 0000");
        var tcc = new TransportFeedback(1, 2, 100, 5, 3, List.of(
                new TransportFeedback.PacketResult(100, java.util.OptionalLong.of(1000)),
                new TransportFeedback.PacketResult(101, java.util.OptionalLong.empty()),
                new TransportFeedback.PacketResult(102, java.util.OptionalLong.of(64_000))));
        var ccfb = new CongestionControlFeedback(1, List.of(new CongestionControlFeedback.StreamReport(2, 50,
                List.of(new CongestionControlFeedback.Metric(true, 0, 10),
                        new CongestionControlFeedback.Metric(false, 0, 0),
                        new CongestionControlFeedback.Metric(true, 1, 20)))), 0x12345678L);
        return new FuzzSeeds()
                .add("compound", "valid-SenderReport.bin", sr)
                .add("compound", "valid-ReceiverReport.bin", FuzzSeeds.hex("81c90007 00000001 " + block))
                .add("compound", "valid-SourceDescription.bin", sdes)
                .add("compound", "valid-Bye.bin", FuzzSeeds.hex("81cb0001 00000001"))
                .add("compound", "valid-App.bin", FuzzSeeds.hex("80cc0002 00000001 41424344"))
                .add("compound", "valid-ExtendedReport.bin", FuzzSeeds.hex("80cf0004 00000001 04000002 aaaaaaaa bbbbbbbb"))
                .add("compound", "valid-Nack.bin", FuzzSeeds.hex("81cd0003 00000001 00000002 0064 0005"))
                .add("compound", "valid-PictureLossIndication.bin", FuzzSeeds.hex("81ce0002 00000001 00000002"))
                .add("compound", "valid-FullIntraRequest.bin", FuzzSeeds.hex("84ce0004 00000001 00000000 00000002 07000000"))
                .add("compound", "valid-Remb.bin", FuzzSeeds.hex("8fce0005 00000001 00000000 52454d42 01 0a0000 00000002"))
                .add("compound", "valid-TransportFeedback.bin", encode(tcc))
                .add("compound", "valid-CongestionControlFeedback.bin", encode(ccfb))
                .add("compound", "valid-UnknownRtcp.bin", FuzzSeeds.hex("80d00001 00000001"))
                .add("compound", "sr-and-sdes.bin", FuzzSeeds.concat(sr, sdes))
                .add("compound", "trailing-bytes.bin", FuzzSeeds.concat(sr, FuzzSeeds.hex("8100")));
    }

    private static byte[] encode(RtcpPacket packet) {
        var buffer = ByteBuffer.allocate(packet.encodedLength());
        packet.writeTo(buffer);
        return buffer.array();
    }
}
