package com.github.auties00.parley.transport;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// [PlainRtpTransport] promises that only well-formed packets count as media, but it never checks the padding of an
/// RTP packet: RFC 3550 section A.1 requires that, with the P bit set, the last octet hold a count of at least one
/// that does not exceed the bytes after the header. A packet whose padding count is 0 or runs into its header (or
/// past the datagram) is delivered, counted as received and defers the media timeout.
@DisplayName("Plain RTP transport and invalid padding")
@Timeout(60)
class PlainRtpInvalidPaddingTest {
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
    @DisplayName("counts as malformed, and never delivers, RTP whose padding count is zero or exceeds its payload")
    void invalidPadding() {
        var path = new Path();
        var transport = PlainRtpTransport.over(path);
        var delivered = new AtomicInteger();
        var observed = new AtomicInteger();
        transport.setRtpReceiver((_, _) -> delivered.incrementAndGet());
        transport.setPacketObserver(_ -> observed.incrementAndGet());
        // V=2, P=1: four payload bytes, the last one a padding count of 200
        var tooLong = ByteBuffer.allocate(16).put((byte) 0xA0).put((byte) 96).putShort((short) 1).putInt(160)
                .putInt(0x1234).put((byte) 1).put((byte) 2).put((byte) 3).put((byte) 200).array();
        // V=2, P=1: a padding count of zero
        var zero = ByteBuffer.allocate(16).put((byte) 0xA0).put((byte) 96).putShort((short) 2).putInt(320)
                .putInt(0x1234).put((byte) 1).put((byte) 2).put((byte) 3).put((byte) 0).array();
        path.receiver.receive(ByteBuffer.wrap(tooLong), 1);
        path.receiver.receive(ByteBuffer.wrap(zero), 2);
        var statistics = transport.statistics();
        assertEquals(0, delivered.get(), "packets handed to the receiver");
        assertEquals(0, observed.get(), "packets that deferred the media timeout");
        assertEquals(2, statistics.malformedPackets(), "malformed packets");
        assertEquals(0, statistics.rtpPacketsReceived(), "packets received");
    }
}
