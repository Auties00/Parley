package com.github.auties00.parley.rtp.fec;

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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// `FecDecoder` documents that it keeps the media packets of the last `MEDIA_WINDOW` (512) sequence numbers. A media
/// packet older than that window (a packet reordered by more than 512, or a NACK retransmission sent on the media
/// SSRC when no RTX stream is negotiated, which `RtpReceiveStream` still feeds to the decoder up to its 2048-packet
/// delivered window) is stored anyway in the ring slot of `sequence & 511`, evicting the packet of the window that
/// slot holds. A repair packet that needed the evicted packet then recovers nothing.
@DisplayName("FEC decoder never evicts a packet of its window for one older than it")
class FecDecoderStaleMediaEvictsWindowTest {
    private static final long SSRC = 0x1234L;

    private static RtpPacket media(int sequence) throws RtpFormatException {
        var payload = new byte[50];
        for (var i = 0; i < payload.length; i++) {
            payload[i] = (byte) (sequence * 7 + i);
        }
        return RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(256)).payloadType(96).ssrc(SSRC)
                .sequence(sequence & 0xFFFF).timestamp(sequence * 3000L).payload(ByteBuffer.wrap(payload))
                .finish()).copy();
    }

    private static byte[] bytes(ByteBuffer buffer) {
        var out = new byte[buffer.remaining()];
        buffer.duplicate().get(out);
        return out;
    }

    @ParameterizedTest
    @EnumSource(value = FecFormat.class, names = {"ULPFEC", "FLEXFEC"})
    @DisplayName("a packet 512 sequence numbers older than the newest does not cost the recovery of a later loss")
    void stalePacketKeepsWindow(FecFormat format) throws Exception {
        var encoder = FecEncoder.create(format, SSRC, 20);
        var frame = new ArrayList<RtpPacket>();
        for (var sequence = 1000; sequence < 1005; sequence++) {
            frame.add(media(sequence));
            encoder.add(frame.getLast());
        }
        List<ByteBuffer> repairs = encoder.flush();
        assertEquals(1, repairs.size(), "one repair packet protects the five packets");
        var decoder = new FecDecoder(format, SSRC);
        for (var packet : frame) {
            if (packet.sequence() != 1003) {
                decoder.addMedia(packet);
            }
        }
        // A late packet from before the window (1000 - 512) arrives before the repair packet
        decoder.addMedia(media(1000 - FecDecoder.MEDIA_WINDOW));
        var recovered = new ArrayList<RtpPacket>();
        for (var repair : repairs) {
            recovered.addAll(decoder.addFec(repair));
        }
        assertEquals(1, recovered.size(), "packet 1003 was not recovered");
        assertEquals(1003, recovered.getFirst().sequence());
        assertArrayEquals(bytes(frame.get(3).buffer()), bytes(recovered.getFirst().buffer()));
    }

    @Test
    @DisplayName("a late FlexFEC retransmission of a packet older than the window does not cost a later recovery")
    void staleRetransmissionKeepsWindow() throws Exception {
        var encoder = FecEncoder.create(FecFormat.FLEXFEC, SSRC, 20);
        var frame = new ArrayList<RtpPacket>();
        for (var sequence = 1000; sequence < 1005; sequence++) {
            frame.add(media(sequence));
            encoder.add(frame.getLast());
        }
        var repairs = encoder.flush();
        var decoder = new FecDecoder(FecFormat.FLEXFEC, SSRC);
        for (var packet : frame) {
            if (packet.sequence() != 1003) {
                decoder.addMedia(packet);
            }
        }
        // An RFC 8627 retransmission (R=1) of packet 488, sent long ago, arrives late; the decoder rebuilds and keeps it
        decoder.addFec(FecEncoder.retransmissionOf(media(1000 - FecDecoder.MEDIA_WINDOW)));
        var recovered = new ArrayList<RtpPacket>();
        for (var repair : repairs) {
            recovered.addAll(decoder.addFec(repair));
        }
        assertEquals(1, recovered.size(), "packet 1003 was not recovered");
        assertArrayEquals(bytes(frame.get(3).buffer()), bytes(recovered.getFirst().buffer()));
    }
}
