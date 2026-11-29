package com.github.auties00.parley.transport;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Checks that [PlainRtpTransport] counts as malformed, and never delivers, an RTP packet whose CSRC list or header
/// extension runs past the datagram or an RTCP packet whose length field does, while well-formed ones still pass.
@DisplayName("Plain RTP transport and truncated headers")
@Timeout(60)
class PlainRtpTruncatedHeaderTest {
    private static final class Path implements DatagramTransport {
        PacketReceiver receiver;

        @Override
        public void send(ByteBuffer datagram) {
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
            this.receiver = receiver;
        }

        @Override
        public int maxDatagramSize() {
            return 1200;
        }

        @Override
        public void close() {
        }
    }

    @Test
    @DisplayName("counts as malformed, and never delivers, RTP and RTCP whose headers run past the datagram")
    void truncatedHeaders() {
        var path = new Path();
        var transport = PlainRtpTransport.over(path);
        var delivered = new AtomicInteger();
        var observed = new AtomicInteger();
        transport.setRtpReceiver((_, _) -> delivered.incrementAndGet());
        transport.setRtcpReceiver((_, _) -> delivered.incrementAndGet());
        transport.setPacketObserver(_ -> observed.incrementAndGet());
        // V=2, CC=15: a 60-byte CSRC list, in a 16-byte datagram
        var csrcs = ByteBuffer.allocate(16).put((byte) 0x8F).put((byte) 96).putShort((short) 1).putInt(160)
                .putInt(0x1234).putInt(0).array();
        // V=2, X=1: a header extension of 0x4000 words, in a 20-byte datagram
        var extension = ByteBuffer.allocate(20).put((byte) 0x90).put((byte) 96).putShort((short) 2).putInt(320)
                .putInt(0x1234).putShort((short) 0xBEDE).putShort((short) 0x4000).putInt(0).array();
        // a receiver report whose length field names 1000 words, in an 8-byte datagram
        var report = ByteBuffer.allocate(8).put((byte) 0x80).put((byte) 201).putShort((short) 1000).putInt(0x1234)
                .array();
        path.receiver.receive(ByteBuffer.wrap(csrcs), 1);
        path.receiver.receive(ByteBuffer.wrap(extension), 2);
        path.receiver.receive(ByteBuffer.wrap(report), 3);
        var statistics = transport.statistics();
        assertEquals(0, delivered.get(), "packets handed to the receivers");
        assertEquals(0, observed.get(), "packets that deferred the media timeout");
        assertEquals(3, statistics.malformedPackets(), "malformed packets");
        assertEquals(0, statistics.rtpPacketsReceived() + statistics.rtcpPacketsReceived(), "packets received");
    }

    @Test
    @DisplayName("delivers RTP with a CSRC list and an extension, and a compound RTCP packet, that fit the datagram")
    void wellFormedHeaders() {
        var path = new Path();
        var transport = PlainRtpTransport.over(path);
        var delivered = new AtomicInteger();
        transport.setRtpReceiver((_, _) -> delivered.incrementAndGet());
        transport.setRtcpReceiver((_, _) -> delivered.incrementAndGet());
        // V=2, X=1, CC=1: one CSRC, a one-word extension and a one-byte payload
        var rtp = ByteBuffer.allocate(25).put((byte) 0x91).put((byte) 96).putShort((short) 1).putInt(160)
                .putInt(0x1234).putInt(0x5678).putShort((short) 0xBEDE).putShort((short) 1).putInt(0).put((byte) 7)
                .array();
        // an empty receiver report followed by an empty SDES packet
        var compound = ByteBuffer.allocate(12).put((byte) 0x80).put((byte) 201).putShort((short) 1).putInt(0x1234)
                .put((byte) 0x80).put((byte) 202).putShort((short) 0).array();
        path.receiver.receive(ByteBuffer.wrap(rtp), 1);
        path.receiver.receive(ByteBuffer.wrap(compound), 2);
        assertEquals(2, delivered.get(), "packets handed to the receivers");
        assertEquals(0, transport.statistics().malformedPackets(), "malformed packets");
    }
}
