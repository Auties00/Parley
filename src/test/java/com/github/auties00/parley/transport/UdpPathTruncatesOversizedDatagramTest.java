package com.github.auties00.parley.transport;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/// A UDP-mode [MediaTransport] reads whole datagrams, so one longer than
/// [SrtpTransport#MAX_RECEIVED_PACKET_LENGTH] reaches the RTP transport at its real length and is dropped as
/// malformed, never delivered or authenticated cut to the limit.
@DisplayName("UDP path truncation of oversized datagrams")
@Timeout(60)
class UdpPathTruncatesOversizedDatagramTest {
    private static final InetSocketAddress LOOPBACK = new InetSocketAddress(InetAddress.getLoopbackAddress(), 0);

    @Test
    @DisplayName("a plain UDP transport drops an RTP datagram longer than 2048 bytes instead of delivering it cut")
    void plainDropsOversized() throws Exception {
        var received = new LinkedBlockingQueue<byte[]>();
        var events = new LinkedBlockingQueue<MediaTransportEvent>();
        try (var trunk = new DatagramSocket(LOOPBACK);
             var transport = MediaTransport.builder().eventListener(events::add)
                     .rtpReceiver((packet, _) -> received.add(SrtpTransportTest.bytes(packet)))
                     .buildUdp(LOOPBACK)) {
            transport.establishPlain((InetSocketAddress) trunk.getLocalSocketAddress());
            var local = transport.localAddress().orElseThrow();
            var oversized = SrtpTransportTest.rtp(0x3333, 1, 3000);
            trunk.send(new DatagramPacket(oversized, oversized.length, local));
            var normal = SrtpTransportTest.rtp(0x3333, 2, 160);
            trunk.send(new DatagramPacket(normal, normal.length, local));
            var first = received.poll(5, TimeUnit.SECONDS);
            assertEquals(normal.length, first == null ? -1 : first.length,
                    "the first packet delivered is the 3012-byte one cut to " + (first == null ? -1 : first.length)
                            + " bytes");
            assertNull(received.poll(200, TimeUnit.MILLISECONDS));
            assertEquals(1, transport.statistics().rtp().orElseThrow().malformedPackets(),
                    "the oversized datagram is counted as malformed");
        }
    }

    @Test
    @DisplayName("an SDES UDP transport counts an SRTP datagram longer than 2048 bytes as malformed, not as a forgery")
    void sdesCountsOversizedAsMalformed() throws Exception {
        var suite = com.github.auties00.srtp.SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var keys = SrtpTransportTest.Keys.of(suite, 42);
        var events = new LinkedBlockingQueue<MediaTransportEvent>();
        try (var peer = new DatagramSocket(LOOPBACK);
             var transport = MediaTransport.builder().eventListener(events::add).buildUdp(LOOPBACK)) {
            transport.establishSdes((InetSocketAddress) peer.getLocalSocketAddress(), keys.first(suite),
                    keys.second(suite));
            var local = transport.localAddress().orElseThrow();
            var oversized = SrtpTransportTest.rtp(0x3333, 1, 3000);
            peer.send(new DatagramPacket(oversized, oversized.length, local));
            var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (System.nanoTime() < deadline) {
                var statistics = transport.statistics().rtp().orElseThrow();
                if (statistics.malformedPackets() + statistics.authenticationFailures() > 0) {
                    break;
                }
                Thread.sleep(20);
            }
            var statistics = transport.statistics().rtp().orElseThrow();
            assertEquals(1, statistics.malformedPackets(), "malformed");
            assertEquals(0, statistics.authenticationFailures(), "authentication failures");
        }
    }
}
