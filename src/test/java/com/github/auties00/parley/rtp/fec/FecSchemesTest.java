package com.github.auties00.parley.rtp.fec;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the mask types of mask encoders and the RFC 8627 row and column (`F=1`) and retransmission (`R=1`)
/// schemes, encoder against decoder, with a fuzz pass over the new header forms.
@DisplayName("FEC schemes")
class FecSchemesTest {
    private static final long SSRC = 0x55667788L;

    static RtpPacket media(int sequence) throws RtpFormatException {
        var payload = new byte[20 + sequence % 7];
        // seed: a fixture packet of the given sequence number
        new Random(sequence).nextBytes(payload);
        return RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(128)).payloadType(96).ssrc(SSRC)
                .sequence(sequence).timestamp(3000L * (sequence / 4)).marker(sequence % 4 == 3)
                .payload(ByteBuffer.wrap(payload)).finish());
    }

    /// Feeds every media packet but the lost ones and every repair payload to a decoder; returns the sequence numbers
    /// it ends up holding.
    static Set<Integer> recover(FecFormat format, List<RtpPacket> packets, List<ByteBuffer> repairs, Set<Integer> lost)
            throws RtpFormatException {
        var decoder = new FecDecoder(format, SSRC);
        var held = new java.util.TreeSet<Integer>();
        for (var packet : packets) {
            if (!lost.contains(packet.sequence())) {
                decoder.addMedia(packet);
                held.add(packet.sequence());
            }
        }
        for (var repair : repairs) {
            for (var recovered : decoder.addFec(repair)) {
                held.add(recovered.sequence());
                assertEquals(packets.get(recovered.sequence() - packets.getFirst().sequence()).buffer(),
                        recovered.buffer(), "recovered packet differs");
            }
        }
        return held;
    }

    @Test
    @DisplayName("random-loss masks recover two scattered losses that interleaved masks cannot")
    void maskTypes() throws Exception {
        var packets = new ArrayList<RtpPacket>();
        for (var sequence = 100; sequence < 108; sequence++) {
            packets.add(media(sequence));
        }
        var lost = Set.of(100, 104);
        for (var type : FecMaskType.values()) {
            var encoder = FecEncoder.create(FecFormat.ULPFEC, SSRC, 50);
            encoder.setMaskType(type);
            packets.forEach(encoder::add);
            var held = recover(FecFormat.ULPFEC, packets, encoder.flush(), lost);
            assertEquals(type == FecMaskType.RANDOM, held.size() == 8, type + " held " + held);
        }
    }

    @Test
    @DisplayName("bursty masks protect consecutive packets with different payloads")
    void burstyMask() {
        var encoder = FecEncoder.create(FecFormat.FLEXFEC, SSRC, 50);
        encoder.setMaskType(FecMaskType.BURSTY);
        for (var i = 0; i < 7; i++) {
            assertFalse(encoder.protects(0, i, 4, 8) && encoder.protects(0, i + 1, 4, 8));
        }
    }

    @Test
    @DisplayName("1-D row FEC (L=5, D=0) recovers one loss per row")
    void rows() throws Exception {
        var encoder = FecEncoder.rowColumn(SSRC, 5, 0, true);
        var packets = new ArrayList<RtpPacket>();
        for (var sequence = 0; sequence < 15; sequence++) {
            packets.add(media(sequence));
            encoder.add(packets.getLast());
        }
        var repairs = encoder.flush();
        assertEquals(3, repairs.size());
        assertEquals(0x40, repairs.getFirst().get(0) & 0xC0, "F=1, R=0");
        assertEquals(5, repairs.getFirst().get(10) & 0xFF, "L");
        assertEquals(0, repairs.getFirst().get(11) & 0xFF, "D");
        assertEquals(15, recover(FecFormat.FLEXFEC, packets, repairs, Set.of(2, 6, 14)).size());
    }

    @Test
    @DisplayName("2-D FEC (L=4, D=3) recovers a burst of two inside one row through the columns")
    void rowsAndColumns() throws Exception {
        var encoder = FecEncoder.rowColumn(SSRC, 4, 3, true);
        var packets = new ArrayList<RtpPacket>();
        for (var sequence = 0; sequence < 12; sequence++) {
            packets.add(media(sequence));
            encoder.add(packets.getLast());
        }
        var repairs = encoder.flush();
        assertEquals(7, repairs.size(), "three rows and four columns");
        assertEquals(12, recover(FecFormat.FLEXFEC, packets, repairs, Set.of(5, 6)).size());
    }

    @Test
    @DisplayName("2-D FEC reuses its row and column parities across blocks of different packet lengths")
    void consecutiveBlocks() throws Exception {
        var encoder = FecEncoder.rowColumn(SSRC, 4, 3, true);
        var packets = new ArrayList<RtpPacket>();
        for (var sequence = 0; sequence < 36; sequence++) {
            packets.add(media(sequence));
            encoder.addOwned(packets.getLast().buffer());
        }
        var repairs = encoder.flush();
        assertEquals(21, repairs.size(), "three blocks of three rows and four columns");
        assertEquals(36, recover(FecFormat.FLEXFEC, packets, repairs, Set.of(1, 13, 14, 30)).size());
    }

    @Test
    @DisplayName("recovers through payloads that arrive before the packets they need, chaining the recoveries")
    void payloadsFirst() throws Exception {
        var packets = new ArrayList<RtpPacket>();
        for (var sequence = 65_530; sequence < 65_542; sequence++) {
            packets.add(media(sequence & 0xFFFF));
        }
        var encoder = FecEncoder.rowColumn(SSRC, 4, 3, true);
        packets.forEach(encoder::add);
        var repairs = encoder.flush();
        var decoder = new FecDecoder(FecFormat.FLEXFEC, SSRC);
        var recovered = new java.util.TreeMap<Integer, RtpPacket>();
        for (var repair : repairs) {
            decoder.addFec(repair).forEach(packet -> recovered.put(packet.sequence(), packet));
        }
        // Two losses in one row: the columns recover them only once the rest of each column arrived
        var lost = Set.of(65_534, 65_535);
        for (var packet : packets) {
            if (!lost.contains(packet.sequence())) {
                var bytes = new byte[packet.length()];
                packet.buffer().get(0, bytes);
                decoder.addOwned(bytes).forEach(rebuilt -> recovered.put(rebuilt.sequence(), rebuilt));
            }
        }
        // A payload missing only the packet still on its way rebuilds it before it arrives, so more than the lost
        // packets come back; every one must equal the packet sent
        assertTrue(recovered.keySet().containsAll(lost), "recovered " + recovered.keySet());
        for (var packet : packets) {
            if (recovered.containsKey(packet.sequence())) {
                assertEquals(packet.buffer(), recovered.get(packet.sequence()).buffer());
            }
        }
        assertEquals(recovered.size(), decoder.recoveredCount());
    }

    @Test
    @DisplayName("restarts the block after a gap in the media sequence")
    void gap() throws Exception {
        var encoder = FecEncoder.rowColumn(SSRC, 3, 0, true);
        encoder.add(media(0));
        encoder.add(media(1));
        encoder.add(media(5));
        encoder.add(media(6));
        encoder.add(media(7));
        var repairs = encoder.flush();
        assertEquals(1, repairs.size());
        assertEquals(5, repairs.getFirst().getShort(8) & 0xFFFF, "SN base of the new block");
    }

    @Test
    @DisplayName("retransmission payloads (R=1) rebuild the packet they repeat, the marker packet first")
    void retransmission() throws Exception {
        var encoder = FecEncoder.retransmission(SSRC, 25);
        var packets = new ArrayList<RtpPacket>();
        for (var sequence = 0; sequence < 4; sequence++) {
            packets.add(media(sequence));
            encoder.add(packets.getLast());
        }
        var repairs = encoder.flush();
        assertEquals(1, repairs.size());
        assertEquals(0x80, repairs.getFirst().get(0) & 0xC0, "R=1, F=0");
        assertEquals(3, repairs.getFirst().getShort(2) & 0xFFFF, "the marker packet is repeated");
        assertEquals(4, recover(FecFormat.FLEXFEC, packets, repairs, Set.of(3)).size());
    }

    @Test
    @DisplayName("recovers only genuine packets from RFC 8627 parity under random CSRC lists")
    void fuzzCsrcs() throws Exception {
        var random = FuzzInputs.random(0xC5C);
        var other = 0x11223344L;
        for (var i = 0; i < FuzzInputs.iterations(2_000); i++) {
            var base = random.nextInt(65_536);
            var count = 2 + random.nextInt(8);
            var own = new ArrayList<RtpPacket>();
            var foreign = new ArrayList<RtpPacket>();
            for (var k = 0; k < count; k++) {
                var sequence = (base + k) & 0xFFFF;
                own.add(media(sequence));
                var bytes = new byte[5 + random.nextInt(40)];
                random.nextBytes(bytes);
                foreign.add(RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(128)).payloadType(96)
                        .ssrc(other).sequence(sequence).timestamp(random.nextInt() & 0xFFFFFFFFL)
                        .payload(ByteBuffer.wrap(bytes)).finish()));
            }
            var foreignParity = random.nextBoolean();
            var encoder = FecEncoder.create(FecFormat.FLEXFEC, foreignParity ? other : SSRC, 100);
            (foreignParity ? foreign : own).forEach(encoder::add);
            var csrcs = new ArrayList<Long>();
            var csrcCount = random.nextInt(4);
            for (var k = 0; k < csrcCount; k++) {
                // A repair stream of the other source never names this one: it cannot be told from a genuine one
                csrcs.add(switch (random.nextInt(3)) {
                    case 0 -> foreignParity ? other : SSRC;
                    case 1 -> other;
                    default -> random.nextInt() & 0xFFFFFFFFL;
                });
            }
            var genuine = !foreignParity && csrcs.equals(List.of(SSRC));
            var lost = random.nextInt(count);
            var decoder = new FecDecoder(FecFormat.FLEXFEC, SSRC);
            for (var k = 0; k < count; k++) {
                if (k != lost) {
                    decoder.addMedia(own.get(k));
                }
            }
            var fecSequence = random.nextInt(65_536);
            for (var repair : encoder.flush()) {
                var packet = RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(2048)).payloadType(98)
                        .ssrc(0x9999L).sequence(fecSequence++ & 0xFFFF).timestamp(0).csrcs(csrcs).payload(repair)
                        .finish());
                for (var recovered : decoder.addFec(packet)) {
                    assertTrue(genuine, "recovered from CSRCs " + csrcs + ", foreign parity " + foreignParity);
                    var index = (recovered.sequence() - base) & 0xFFFF;
                    assertEquals(own.get(index).buffer(), recovered.buffer(), "recovered packet differs");
                }
            }
            assertEquals(genuine ? 1 : 0, decoder.recoveredCount(), "CSRCs " + csrcs);
        }
    }

    @ParameterizedTest
    @EnumSource(value = FecFormat.class, names = {"FLEXFEC", "FLEXFEC_03"})
    @DisplayName("decodes random repair payloads with RtpFormatException as the only failure")
    void fuzz(FecFormat format) throws Exception {
        var random = FuzzInputs.random(0xFEC);
        var decoder = new FecDecoder(format, SSRC);
        for (var sequence = 0; sequence < 20; sequence++) {
            decoder.addMedia(media(sequence));
        }
        for (var i = 0; i < FuzzInputs.iterations(20_000); i++) {
            var bytes = new byte[random.nextInt(64)];
            random.nextBytes(bytes);
            if (bytes.length > 0 && random.nextBoolean()) {
                bytes[0] = (byte) (random.nextBoolean() ? 0x40 : 0x80);
            }
            try {
                decoder.addFec(ByteBuffer.wrap(bytes));
            } catch (RtpFormatException expected) {
                // malformed repair payloads fail this way only
            }
        }
        assertTrue(decoder.recoveredCount() >= 0);
    }
}
