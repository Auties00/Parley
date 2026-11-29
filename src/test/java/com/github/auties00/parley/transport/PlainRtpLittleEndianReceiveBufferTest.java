package com.github.auties00.parley.transport;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Checks that the receive-side well-formedness check of [PlainRtpTransport] reads the RTP header extension length
/// and the RTCP length fields in network byte order, whatever the byte order of the buffer the path hands over.
@DisplayName("Plain RTP transport and a little-endian receive buffer")
@Timeout(60)
class PlainRtpLittleEndianReceiveBufferTest {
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

    /// A receiver report with one report block: 32 bytes, length field 7.
    private static byte[] receiverReport() {
        return ByteBuffer.allocate(32).put((byte) 0x81).put((byte) 201).putShort((short) 7).putInt(0x11111111)
                .putInt(0x22222222).putInt(0).putInt(100).putInt(0).putInt(0).putInt(0).array();
    }

    /// An RTP packet with a one-word header extension (RFC 8285 one-byte form) and four payload bytes: 24 bytes.
    private static byte[] rtpWithExtension() {
        return ByteBuffer.allocate(24).put((byte) 0x90).put((byte) 96).putShort((short) 1).putInt(160)
                .putInt(0x1234).putShort((short) 0xBEDE).putShort((short) 1).putInt(0x10AA0000)
                .putInt(0x01020304).array();
    }

    @Test
    @DisplayName("delivers valid RTCP and RTP with an extension whatever the byte order of the path's buffer")
    void littleEndianPath() {
        var path = new Path();
        var transport = PlainRtpTransport.over(path);
        var rtp = new AtomicInteger();
        var rtcp = new AtomicInteger();
        transport.setRtpReceiver((_, _) -> rtp.incrementAndGet());
        transport.setRtcpReceiver((_, _) -> rtcp.incrementAndGet());

        // the same bytes in big-endian buffers are delivered
        path.receiver.receive(ByteBuffer.wrap(receiverReport()), 1);
        path.receiver.receive(ByteBuffer.wrap(rtpWithExtension()), 2);
        assertEquals(1, rtcp.get(), "RTCP delivered from a big-endian buffer");
        assertEquals(1, rtp.get(), "RTP delivered from a big-endian buffer");

        path.receiver.receive(ByteBuffer.wrap(receiverReport()).order(ByteOrder.LITTLE_ENDIAN), 3);
        path.receiver.receive(ByteBuffer.wrap(rtpWithExtension()).order(ByteOrder.LITTLE_ENDIAN), 4);
        var statistics = transport.statistics();
        assertEquals(0, statistics.malformedPackets(), "valid packets counted as malformed");
        assertEquals(2, rtcp.get(), "RTCP delivered from a little-endian buffer");
        assertEquals(2, rtp.get(), "RTP delivered from a little-endian buffer");
    }

    @Test
    @DisplayName("drops RTP whose header extension runs past the datagram whatever the byte order of the path's buffer")
    void truncatedExtension() {
        var path = new Path();
        var transport = PlainRtpTransport.over(path);
        var rtp = new AtomicInteger();
        transport.setRtpReceiver((_, _) -> rtp.incrementAndGet());
        // the extension claims 256 words (bytes 01 00) in a 24-byte datagram
        var truncated = rtpWithExtension();
        truncated[14] = 1;
        truncated[15] = 0;

        path.receiver.receive(ByteBuffer.wrap(truncated.clone()), 1);
        path.receiver.receive(ByteBuffer.wrap(truncated.clone()).order(ByteOrder.LITTLE_ENDIAN), 2);
        assertEquals(0, rtp.get(), "truncated RTP delivered");
        assertEquals(2, transport.statistics().malformedPackets(), "truncated RTP counted as malformed");
    }
}
