package com.github.auties00.parley.rtp.fec;

import com.code_intelligence.jazzer.junit.FuzzTest;
import com.github.auties00.parley.fuzz.Fuzz;
import com.github.auties00.parley.fuzz.FuzzBytes;
import com.github.auties00.parley.fuzz.FuzzRun;
import com.github.auties00.parley.fuzz.FuzzSeeds;
import com.github.auties00.parley.payload.TestPackets;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/// The fuzz targets of the repair payloads a receiver reads: RED (RFC 2198), ULPFEC (RFC 5109), FlexFEC (RFC 8627)
/// and RTX (RFC 4588), and of the FEC decoder that recovers packets from them (`tools/fuzz/README.md`).
class FecFuzzTargets {
    /// The SSRC of the protected stream and the payload type of its media in the targets.
    static final long SSRC = 0x1234_5678L;
    static final int MEDIA_PAYLOAD_TYPE = 96;

    /// The first byte chooses the payload: RED, ULPFEC, FlexFEC, the FlexFEC of draft 03, an RTX packet, or a FlexFEC
    /// retransmission; the rest is the payload (the whole packet for RTX).
    @FuzzTest
    void repair(byte[] data) throws Exception {
        var run = Fuzz.start();
        var input = FuzzBytes.of(data);
        var kind = input.choice(6);
        var payload = input.rest();
        switch (kind) {
            case 0 -> red(run, payload);
            case 1 -> run.value("ULPFEC", RtpFormatException.class,
                    () -> FecCodec.parse(FecFormat.ULPFEC, ByteBuffer.wrap(payload))).ifPresent(parsed -> run.output("Ulpfec"));
            case 2 -> run.value("FlexFEC", RtpFormatException.class,
                    () -> FecCodec.parse(FecFormat.FLEXFEC, ByteBuffer.wrap(payload))).ifPresent(parsed -> run.output("Flexfec"));
            case 3 -> run.value("FlexFEC-03", RtpFormatException.class,
                    () -> FecCodec.parse(FecFormat.FLEXFEC_03, ByteBuffer.wrap(payload))).ifPresent(parsed -> run.output("Flexfec03"));
            case 4 -> rtx(run, payload);
            default -> run.value("FlexFEC retransmission", RtpFormatException.class,
                    () -> FecCodec.decodeRetransmission(ByteBuffer.wrap(payload))).ifPresent(packet -> {
                        run.require(Arrays.equals(Arrays.copyOfRange(packet, 12, packet.length),
                                        Arrays.copyOfRange(payload, 12, payload.length)),
                                () -> "a retransmitted packet whose payload is not the bytes after the FEC header");
                        run.output("FlexfecRetransmission");
                    });
        }
    }

    /// The RTP timestamp of the RED packets of the target, from which each redundant block's offset is subtracted.
    private static final long RED_TIMESTAMP = 90_000;

    /// Decodes a RED payload and holds every block to an independent reading of the header list of RFC 2198 section 3:
    /// a redundant block's header is the F bit, a 7-bit payload type, a 14-bit timestamp offset and a 10-bit block
    /// length; the primary's is the F bit clear and a 7-bit payload type; the block data follows the last header, in
    /// header order, and the primary takes what is left.
    private static void red(FuzzRun run, byte[] payload) throws Exception {
        var blocks = run.value("RED", RtpFormatException.class, () -> Red.decode(ByteBuffer.wrap(payload),
                RED_TIMESTAMP));
        if (blocks.isEmpty()) {
            return;
        }
        var list = blocks.get();
        run.require(!list.isEmpty() && list.getLast().primary(), () -> "RED blocks without the primary last: " + list);
        var types = new java.util.ArrayList<Integer>();
        var offsets = new java.util.ArrayList<Integer>();
        var lengths = new java.util.ArrayList<Integer>();
        var at = 0;
        while (true) {
            var position = at;
            run.require(at < payload.length, () -> "accepted a RED header list that ends at byte " + position
                    + " without a primary header (RFC 2198 section 3)");
            var first = payload[at] & 0xFF;
            if ((first & 0x80) == 0) {
                types.add(first & 0x7F);
                at++;
                break;
            }
            run.require(at + 4 <= payload.length, () -> "accepted a redundant header cut at byte " + position
                    + " (RFC 2198 section 3: 4 bytes)");
            var word = (payload[at + 1] & 0xFF) << 16 | (payload[at + 2] & 0xFF) << 8 | payload[at + 3] & 0xFF;
            types.add(first & 0x7F);
            offsets.add(word >>> 10);
            lengths.add(word & 0x3FF);
            at += 4;
        }
        var redundant = lengths.size();
        run.require(list.size() == redundant + 1, () -> list.size() + " blocks for " + (redundant + 1)
                + " headers (RFC 2198 section 3)");
        var data = at;
        for (var index = 0; index < list.size(); index++) {
            var block = list.get(index);
            var position = index;
            var primary = index == redundant;
            run.require(block.primary() == primary, () -> "block " + position + " primary=" + block.primary());
            run.require(block.payloadType() == types.get(index), () -> "block " + position + " payload type "
                    + block.payloadType() + ", RFC 2198 reads " + types.get(position));
            var offset = primary ? 0 : offsets.get(index);
            var timestamp = (RED_TIMESTAMP - offset) & 0xFFFF_FFFFL;
            run.require(block.timestamp() == timestamp, () -> "block " + position + " timestamp " + block.timestamp()
                    + ", RFC 2198 reads the offset " + offset + ", so " + timestamp);
            var length = primary ? payload.length - data : lengths.get(index);
            var start = data;
            run.require(length >= 0 && start + length <= payload.length, () -> "accepted redundant blocks of more bytes"
                    + " than the payload holds after its headers (RFC 2198 section 3)");
            var actual = new byte[block.data().remaining()];
            block.data().duplicate().get(actual);
            run.require(java.util.Arrays.equals(actual, Arrays.copyOfRange(payload, start, start + length)),
                    () -> "block " + position + " holds " + actual.length + " bytes, RFC 2198 reads the " + length
                            + " bytes at " + start);
            data += length;
        }
        run.output("Red");
    }

    /// Restores an RTX packet: the original sequence number is the first two bytes of its payload and the original
    /// payload what follows them (RFC 4588 section 4).
    private static void rtx(FuzzRun run, byte[] bytes) throws Exception {
        var packet = run.value("RTP", RtpFormatException.class, () -> RtpPacket.parse(ByteBuffer.wrap(bytes)));
        if (packet.isEmpty()) {
            return;
        }
        var rtx = packet.get();
        var restored = run.value("RTX", RtpFormatException.class, () -> Rtx.restore(rtx, MEDIA_PAYLOAD_TYPE, SSRC));
        if (restored.isEmpty()) {
            return;
        }
        var original = restored.get();
        var rtxPayload = new byte[rtx.payloadLength()];
        rtx.payload().duplicate().get(rtxPayload);
        var osn = (rtxPayload[0] & 0xFF) << 8 | rtxPayload[1] & 0xFF;
        run.require(original.sequence() == osn, () -> "restored sequence " + original.sequence() + ", the OSN is "
                + osn + " (RFC 4588 section 4)");
        run.require(original.ssrc() == SSRC && original.payloadType() == MEDIA_PAYLOAD_TYPE,
                () -> "restored SSRC " + original.ssrc() + " and payload type " + original.payloadType());
        var restoredPayload = new byte[original.payloadLength()];
        original.payload().duplicate().get(restoredPayload);
        run.require(Arrays.equals(restoredPayload, Arrays.copyOfRange(rtxPayload, 2, rtxPayload.length)),
                () -> "a restored payload that is not the RTX payload after the OSN (RFC 4588 section 4)");
        run.output("Rtx");
    }

    /// The first byte chooses the format, ULPFEC, FlexFEC or the FlexFEC of draft 03; then packets, each a kind byte (even: media, odd: FEC)
    /// and an RTP packet. Every packet the decoder recovers must be an RTP packet of the protected stream.
    @FuzzTest
    void fecDecoder(byte[] data) throws Exception {
        var run = Fuzz.start();
        var input = FuzzBytes.of(data);
        var format = FecFormat.values()[input.choice(FecFormat.values().length)];
        var decoder = new FecDecoder(format, SSRC);
        for (var part : input.packets()) {
            if (part.length == 0) {
                continue;
            }
            var fec = (part[0] & 1) == 1;
            var bytes = Arrays.copyOfRange(part, 1, part.length);
            var packet = run.value("RTP", RtpFormatException.class, () -> RtpPacket.parse(ByteBuffer.wrap(bytes)));
            if (packet.isEmpty()) {
                continue;
            }
            var recovered = fec
                    ? run.value("FEC", RtpFormatException.class, () -> format == FecFormat.FLEXFEC
                    ? decoder.addFec(packet.get()) : decoder.addFec(packet.get().payload()))
                    : run.value("media", RtpFormatException.class, () -> decoder.addMedia(packet.get()));
            if (recovered.isEmpty()) {
                continue;
            }
            for (var repaired : recovered.get()) {
                run.require(repaired.ssrc() == SSRC, () -> "recovered a packet of SSRC " + repaired.ssrc());
                var copy = new byte[repaired.length()];
                repaired.buffer().get(0, copy);
                run.value("recovered RTP", RtpFormatException.class, () -> RtpPacket.parse(ByteBuffer.wrap(copy)));
                run.require(run.rejections().stream().noneMatch(r -> r.startsWith("recovered RTP")),
                        () -> "recovered a packet that is not RTP: " + run.rejections());
                run.output("Recovered");
            }
        }
        decoder.recoveredCount();
        decoder.discardedCount();
        decoder.pendingCount();
    }


    /// {@return the seeds: a RED payload laid out by RFC 2198 section 3, an RTX packet by RFC 4588 section 4, and the
    /// ULPFEC and FlexFEC payloads Parley's encoder writes for three media packets, which with two of them recover the
    /// third}
    static FuzzSeeds seeds() {
        var media = new java.util.ArrayList<RtpPacket>();
        for (var i = 0; i < 3; i++) {
            media.add(TestPackets.packet(MEDIA_PAYLOAD_TYPE, i == 2, 1000 + i, 9000, SSRC,
                    ByteBuffer.wrap(FuzzSeeds.utf8("media payload number " + i)), Map.of(), List.of()));
        }
        var seeds = new FuzzSeeds()
                // a redundant block of PT 0, offset 160 and 10 bytes, then the primary of PT 0 and 5 bytes
                .add("repair", "valid-Red.bin", FuzzSeeds.hex("00 80 02800a 00 00112233445566778899 aabbccddee"))
                // an RTX packet of PT 97 whose payload starts with the OSN 0x03e8
                .add("repair", "valid-Rtx.bin", FuzzSeeds.hex("04 8061 0007 00002328 0badf00d 03e8 01020304"))
                .add("repair", "red-overrun.bin", FuzzSeeds.hex("00 80 0280ff 00 0011"));
        for (var format : FecFormat.values()) {
            var encoder = FecEncoder.create(format, SSRC, 100);
            for (var packet : media) {
                encoder.add(packet);
            }
            var payloads = encoder.flush();
            var choice = format.ordinal() + 1;
            var kind = switch (format) {
                case ULPFEC -> "Ulpfec";
                case FLEXFEC -> "Flexfec";
                case FLEXFEC_03 -> "Flexfec03";
            };
            if (!payloads.isEmpty()) {
                var fec = FuzzSeeds.bytes(payloads.getFirst());
                seeds.add("repair", "valid-" + kind + ".bin", FuzzSeeds.concat(FuzzSeeds.u8(choice), fec));
                var parts = new java.util.ArrayList<byte[]>();
                parts.add(FuzzSeeds.u8(format.ordinal()));
                parts.add(FuzzSeeds.concat(FuzzSeeds.u8(0), FuzzSeeds.bytes(media.get(0).buffer())));
                parts.add(FuzzSeeds.concat(FuzzSeeds.u8(0), FuzzSeeds.bytes(media.get(2).buffer())));
                for (var i = 0; i < payloads.size(); i++) {
                    var fecPacket = TestPackets.packet(110, i == payloads.size() - 1, 7 + i, 9000, 0x5555_5555L,
                            payloads.get(i).duplicate(), Map.of(), format == FecFormat.FLEXFEC ? List.of(SSRC) : List.of());
                    parts.add(FuzzSeeds.concat(FuzzSeeds.u8(1), FuzzSeeds.bytes(fecPacket.buffer())));
                }
                var joined = com.github.auties00.parley.fuzz.FuzzBytes.join(parts.subList(1, parts.size()));
                seeds.add("fecDecoder", "valid-Recovered-" + kind.toLowerCase(java.util.Locale.ROOT) + ".bin",
                        FuzzSeeds.concat(parts.getFirst(), joined));
            }
        }
        seeds.add("repair", "valid-FlexfecRetransmission.bin", FuzzSeeds.concat(FuzzSeeds.u8(5),
                FuzzSeeds.bytes(FecEncoder.retransmissionOf(media.get(1)))));
        return seeds;
    }
}
