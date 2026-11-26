package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/// Covers single NAL unit packets whose NAL unit is only its two-byte header: an end of sequence (type 36) or end of
/// bitstream (type 37) NAL unit has an empty RBSP, so RFC 7798 carries it as a two-byte packet (four with a DONL,
/// or a PACI packet with nothing after its header extension), which Parley's own packetizer sends.
@DisplayName("H.265 single NAL unit packets of a header-only NAL unit")
class H265HeaderOnlyNalUnitTest {
    /// An end of sequence NAL unit: type 36, layer 0, TID 0 + 1.
    private static final byte[] END_OF_SEQUENCE = {0x48, 0x01};

    /// An IDR slice starting a picture, which precedes the end of sequence in an access unit.
    private static final byte[] IDR = {0x26, 0x01, (byte) 0xA0, 0x11, 0x22, 0x33};

    /// The Annex B start code.
    private static final byte[] START = {0, 0, 0, 1};

    /// {@return the concatenation of byte arrays}
    private static byte[] concat(byte[]... parts) {
        var out = new ByteArrayOutputStream();
        for (var part : parts) {
            out.writeBytes(part);
        }
        return out.toByteArray();
    }

    /// {@return the access unit two packets assemble into: the IDR slice, then `last`}
    private static byte[] assemble(H265Format format, byte[] idr, byte[] last) throws PayloadFormatException {
        var packets = List.of(TestPackets.packet(96, false, 1, 0, ByteBuffer.wrap(idr)),
                TestPackets.packet(96, true, 2, 0, ByteBuffer.wrap(last)));
        return TestPackets.assemble(format.depacketizer(), packets).toByteArray();
    }

    @Test
    @DisplayName("assembles a two-byte end of sequence packet")
    void plain() throws PayloadFormatException {
        var format = new H265Format(Codec.h265());
        assertArrayEquals(concat(START, IDR, START, END_OF_SEQUENCE), assemble(format, IDR, END_OF_SEQUENCE));
    }

    @Test
    @DisplayName("assembles an end of sequence packet with a DONL and nothing after it")
    void decodingOrderNumbers() throws PayloadFormatException {
        var format = new H265Format(Codec.h265().withFormatParameters(Map.of("sprop-max-don-diff", "4")));
        var idr = concat(new byte[]{IDR[0], IDR[1], 0, 0}, Arrays.copyOfRange(IDR, 2, IDR.length));
        var end = concat(END_OF_SEQUENCE, new byte[]{0, 1});
        assertArrayEquals(concat(START, IDR, START, END_OF_SEQUENCE), assemble(format, idr, end));
        var truncated = concat(END_OF_SEQUENCE, new byte[]{0});
        assertFalse(TestPackets.valid(format.depacketizer(), TestPackets.packet(96, true, 1, 0,
                ByteBuffer.wrap(truncated))));
    }

    @Test
    @DisplayName("assembles a PACI packet wrapping an end of sequence NAL unit")
    void paci() throws PayloadFormatException {
        var format = new H265Format(Codec.h265());
        // PACI payload header, then A = 0, cType = 36 and a two-byte extension, and nothing after it
        var wrapped = new byte[]{0x64, 0x01, (byte) (36 << 1), (byte) (2 << 4), (byte) 0xAA, (byte) 0xBB};
        assertArrayEquals(concat(START, IDR, START, END_OF_SEQUENCE), assemble(format, IDR, wrapped));
        var fragment = new byte[]{0x64, 0x01, (byte) (49 << 1), 0};
        assertFalse(TestPackets.valid(format.depacketizer(), TestPackets.packet(96, true, 1, 0,
                ByteBuffer.wrap(fragment))));
    }

    @Test
    @DisplayName("round-trips an access unit ending in an end of sequence NAL unit through Parley's own packetizer")
    void roundTripsOwnPacketizer() throws PayloadFormatException {
        var slice = new byte[3000];
        Arrays.fill(slice, (byte) 0x55);
        slice[0] = 0x02;
        slice[1] = 0x01;
        slice[2] = (byte) 0x80;
        var unit = concat(START, slice, START, END_OF_SEQUENCE);
        var format = new H265Format(Codec.h265());
        var payloads = format.packetizer().packetize(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(unit), 9000,
                false));
        var depacketizer = format.depacketizer();
        var parsed = new ArrayList<ParsedPacket>();
        for (var packet : TestPackets.packets(payloads, 96, 100, 9000)) {
            parsed.add(depacketizer.parse(packet));
        }
        assertArrayEquals(unit, depacketizer.assemble(parsed).toByteArray());
    }
}
