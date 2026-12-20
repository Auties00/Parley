package com.github.auties00.parley.transport;

import com.github.auties00.parley.ice.IceGatheringState;
import com.github.auties00.parley.ice.IceRole;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.ClosedChannelException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the unprotected `RTP/AVP` path: [PlainRtpTransport] on its own (bytes on the wire, buffer contract,
/// classification, retired SSRCs, counters) and through [MediaTransport] over UDP and ICE, with an RTP session on
/// top, against a raw socket standing in for a SIP trunk.
@DisplayName("Plain RTP transport")
@Timeout(60)
class PlainRtpTransportTest {
    private static final InetSocketAddress LOOPBACK = new InetSocketAddress(InetAddress.getLoopbackAddress(), 0);

    /// A path that records what is sent and lets the test deliver datagrams.
    private static final class RecordingPath implements DatagramTransport {
        final List<byte[]> sent = new ArrayList<>();
        PacketReceiver receiver;

        @Override
        public void send(ByteBuffer datagram) {
            var bytes = new byte[datagram.remaining()];
            datagram.get(bytes);
            sent.add(bytes);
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

    private static byte[] receiverReport(long ssrc) {
        return ByteBuffer.allocate(8).put((byte) 0x80).put((byte) 201).putShort((short) 1).putInt((int) ssrc).array();
    }

    @Test
    @DisplayName("sends RTP and RTCP byte for byte, leaving the caller's buffer as it was, with no overhead")
    void sendsAsIs() throws IOException {
        var path = new RecordingPath();
        var transport = PlainRtpTransport.over(path);
        var rtp = SrtpTransportTest.rtp(0x1234, 7, 160);
        var buffer = ByteBuffer.wrap(rtp.clone()).position(0).limit(rtp.length);
        transport.sendRtp(buffer);
        transport.sendRetainedRtp(buffer.asReadOnlyBuffer());
        transport.sendRtcp(ByteBuffer.wrap(receiverReport(0x1234)));
        assertEquals(0, buffer.position());
        assertEquals(rtp.length, buffer.limit());
        assertArrayEquals(rtp, Arrays.copyOf(buffer.array(), rtp.length));
        assertEquals(3, path.sent.size());
        assertArrayEquals(rtp, path.sent.get(0));
        assertArrayEquals(rtp, path.sent.get(1));
        assertArrayEquals(receiverReport(0x1234), path.sent.get(2));
        assertEquals(0, transport.protectionOverhead());
        var statistics = transport.statistics();
        assertTrue(statistics.suite().isEmpty());
        assertEquals(2, statistics.rtpPacketsSent());
        assertEquals(2L * rtp.length, statistics.rtpBytesSent());
        assertEquals(1, statistics.rtcpPacketsSent());
    }

    @Test
    @DisplayName("hands RTP and RTCP to their receivers, counts malformed packets and drops after close as unkeyed, copying a read-only one")
    void receives() {
        var path = new RecordingPath();
        var transport = PlainRtpTransport.over(path);
        var rtp = new LinkedBlockingQueue<byte[]>();
        var rtcp = new LinkedBlockingQueue<byte[]>();
        var observed = new AtomicInteger();
        transport.setRtpReceiver((packet, _) -> {
            assertTrue(!packet.isReadOnly());
            assertEquals(0, packet.position());
            rtp.add(SrtpTransportTest.bytes(packet));
        });
        transport.setRtcpReceiver((packet, _) -> rtcp.add(SrtpTransportTest.bytes(packet)));
        transport.setPacketObserver(_ -> observed.incrementAndGet());
        var media = SrtpTransportTest.rtp(9, 1, 20);
        path.receiver.receive(ByteBuffer.wrap(media).asReadOnlyBuffer(), 1);
        path.receiver.receive(ByteBuffer.wrap(SrtpTransportTest.senderReport(9)), 2);
        path.receiver.receive(ByteBuffer.wrap(new byte[]{(byte) 0x80, 111, 0}), 3);
        path.receiver.receive(ByteBuffer.wrap(new byte[12]), 4);
        path.receiver.receive(ByteBuffer.allocate(SrtpOptions.DEFAULT_MAX_RECEIVED_PACKET_LENGTH + 1)
                .put(0, (byte) 0x80), 5);
        assertArrayEquals(media, rtp.poll());
        assertArrayEquals(SrtpTransportTest.senderReport(9), rtcp.poll());
        assertNull(rtp.poll());
        assertEquals(2, observed.get());
        var statistics = transport.statistics();
        assertEquals(1, statistics.rtpPacketsReceived());
        assertEquals(1, statistics.rtcpPacketsReceived());
        assertEquals(3, statistics.malformedPackets());
        assertEquals(0, statistics.authenticationFailures());
        transport.close();
        path.receiver.receive(ByteBuffer.wrap(media), 6);
        assertNull(rtp.poll());
        var closed = transport.statistics();
        assertEquals(1, closed.rtpPacketsReceived());
        assertEquals(1, closed.unkeyedPackets());
        assertThrows(ClosedChannelException.class, () -> transport.sendRtp(ByteBuffer.wrap(media)));
    }

    @Test
    @DisplayName("rejects, with the documented IllegalArgumentException, packets too short to be RTP or RTCP")
    void tooShort() {
        var path = new RecordingPath();
        var transport = PlainRtpTransport.over(path);
        assertThrows(IllegalArgumentException.class, () -> transport.sendRtp(ByteBuffer.allocate(11)));
        assertThrows(IllegalArgumentException.class, () -> transport.sendRetainedRtp(ByteBuffer.allocate(0)));
        assertThrows(IllegalArgumentException.class, () -> transport.sendRtcp(ByteBuffer.allocate(7)));
        assertEquals(0, path.sent.size());
    }

    @Test
    @DisplayName("refuses RTP and RTCP of a retired SSRC, whatever the byte order of the buffer")
    void retiredSource() throws IOException {
        var path = new RecordingPath();
        var transport = PlainRtpTransport.over(path);
        transport.retireSendSource(0x42);
        transport.retireSendSource(0x42);
        assertThrows(IOException.class, () -> transport.sendRtp(ByteBuffer.wrap(SrtpTransportTest.rtp(0x42, 1, 10))));
        assertThrows(IOException.class, () -> transport.sendRtcp(ByteBuffer.wrap(receiverReport(0x42))));
        assertThrows(IOException.class, () -> transport.sendRtp(
                ByteBuffer.wrap(SrtpTransportTest.rtp(0x42, 1, 10)).order(ByteOrder.LITTLE_ENDIAN)));
        assertThrows(IOException.class, () -> transport.sendRtcp(
                ByteBuffer.wrap(receiverReport(0x42)).order(ByteOrder.LITTLE_ENDIAN)));
        transport.sendRtp(ByteBuffer.wrap(SrtpTransportTest.rtp(0x43, 1, 10)));
        assertEquals(1, path.sent.size());
        assertThrows(IllegalArgumentException.class, () -> transport.retireSendSource(-1));
    }

    @Test
    @DisplayName("carries RTP/AVP media to and from a raw UDP socket, ignoring a third host, over a fixed address")
    void udpTrunk() throws Exception {
        var events = new LinkedBlockingQueue<MediaTransportEvent>();
        var received = new LinkedBlockingQueue<byte[]>();
        try (var trunk = new DatagramSocket(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
             var stranger = new DatagramSocket(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
             var transport = MediaTransportTest.builder(events)
                     .rtpReceiver((packet, _) -> received.add(SrtpTransportTest.bytes(packet))).buildUdp(LOOPBACK)) {
            trunk.setSoTimeout(5_000);
            transport.establishPlain((InetSocketAddress) trunk.getLocalSocketAddress());
            assertInstanceOf(PlainRtpTransport.class, transport.rtp().orElseThrow());
            assertEquals(0, transport.protectionOverhead());
            var established = MediaTransportTest.next(events, MediaTransportEvent.Established.class);
            assertEquals(new MediaTransportProtection.Plain(), established.protection(), "reported as unprotected");
            assertFalse(established.protection().isProtected());
            assertEquals(java.util.Optional.empty(), established.profile());
            var outbound = SrtpTransportTest.rtp(0x1111, 1, 160);
            transport.sendRtp(ByteBuffer.wrap(outbound));
            var datagram = new DatagramPacket(new byte[2048], 2048);
            trunk.receive(datagram);
            assertArrayEquals(outbound, Arrays.copyOf(datagram.getData(), datagram.getLength()), "sent as it is");
            var local = transport.localAddress().orElseThrow();
            var forged = SrtpTransportTest.rtp(0x2222, 1, 160);
            stranger.send(new DatagramPacket(forged, forged.length, local));
            var inbound = SrtpTransportTest.rtp(0x3333, 1, 160);
            trunk.send(new DatagramPacket(inbound, inbound.length, local));
            assertArrayEquals(inbound, received.poll(5, TimeUnit.SECONDS));
            assertNull(received.poll(200, TimeUnit.MILLISECONDS), "the third host's packet is dropped");
            assertEquals(trunk.getLocalSocketAddress(), transport.remoteAddress().orElseThrow(), "no latching");
            assertTrue(transport.statistics().lastMediaNanos().isPresent());
            assertEquals(1, transport.statistics().rtp().orElseThrow().rtpPacketsReceived());
        }
    }

    @Test
    @DisplayName("runs RtpSessions over two plain transports, keeping their media timeouts fed")
    void sessionOverPlain() throws Exception {
        var eventsA = new LinkedBlockingQueue<MediaTransportEvent>();
        var eventsB = new LinkedBlockingQueue<MediaTransportEvent>();
        var timeout = Duration.ofMillis(1500);
        try (var a = MediaTransportTest.builder(eventsA).mediaTimeout(timeout).buildUdp(LOOPBACK);
             var b = MediaTransportTest.builder(eventsB).mediaTimeout(timeout).buildUdp(LOOPBACK)) {
            a.establishPlain(b.localAddress().orElseThrow());
            b.establishPlain(a.localAddress().orElseThrow());
            var received = new AtomicInteger();
            try (var sessionA = com.github.auties00.parley.rtp.session.RtpSession.builder(a.rtp().orElseThrow())
                    .cname("a").build();
                 var sessionB = com.github.auties00.parley.rtp.session.RtpSession.builder(b.rtp().orElseThrow())
                         .cname("b").unsignaledStreamListener(_ -> received.incrementAndGet()).build()) {
                var stream = sessionA.createSendStream(com.github.auties00.parley.rtp.session.SendStreamConfig
                        .builder("0", 0x1234, 0, 8_000).build());
                var reverse = sessionB.createSendStream(com.github.auties00.parley.rtp.session.SendStreamConfig
                        .builder("0", 0x5678, 0, 8_000).build());
                var payload = List.of(com.github.auties00.parley.payload.PacketizedPayload.of(
                        ByteBuffer.wrap(new byte[160]), false));
                var end = System.nanoTime() + timeout.multipliedBy(3).toNanos();
                for (var timestamp = 0L; System.nanoTime() < end; timestamp += 160) {
                    stream.send(payload, timestamp, com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.AUDIO);
                    reverse.send(payload, timestamp, com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.AUDIO);
                    Thread.sleep(20);
                }
                for (var events : List.of(eventsA, eventsB)) {
                    for (var event : events) {
                        assertTrue(!(event instanceof MediaTransportEvent.Failed), "the transport failed: " + event);
                    }
                }
                assertTrue(received.get() > 0, "B saw A's stream");
                assertTrue(b.statistics().rtp().orElseThrow().rtpPacketsReceived() > 10);
            }
        }
    }

    @Test
    @DisplayName("fails with MediaTimeout when the plain peer stays silent")
    void plainMediaTimeout() throws Exception {
        var events = new LinkedBlockingQueue<MediaTransportEvent>();
        try (var trunk = new DatagramSocket(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
             var transport = MediaTransportTest.builder(events).mediaTimeout(Duration.ofMillis(400)).buildUdp(LOOPBACK)) {
            transport.establishPlain((InetSocketAddress) trunk.getLocalSocketAddress());
            var failed = MediaTransportTest.next(events, MediaTransportEvent.Failed.class);
            var failure = assertInstanceOf(MediaTransportFailure.MediaTimeout.class, failed.failure());
            assertEquals(0, failure.authenticationFailures());
            assertFalse(failure.message().contains("SRTP"), failure.message());
            assertTrue(failure.message().startsWith("no media for "), failure.message());
            assertThrows(ClosedChannelException.class,
                    () -> transport.sendRtp(ByteBuffer.wrap(SrtpTransportTest.rtp(1, 1, 10))));
        }
    }

    @Test
    @DisplayName("refuses a plain establishment in the other mode or after another establishment")
    void misuse() throws Exception {
        try (var udp = MediaTransportTest.builder(new LinkedBlockingQueue<>()).buildUdp(LOOPBACK)) {
            assertThrows(IllegalStateException.class, () -> udp.establishPlain(
                    com.github.auties00.parley.ice.IceParameters.generate(), List.of(), Duration.ofSeconds(1)));
            udp.establishPlain(new InetSocketAddress(InetAddress.getLoopbackAddress(), 9));
            assertThrows(IllegalStateException.class,
                    () -> udp.establishPlain(new InetSocketAddress(InetAddress.getLoopbackAddress(), 9)));
        }
    }

    @Test
    @DisplayName("connects over ICE and carries plain RTP both ways")
    void overIce() throws Exception {
        var rtpAtA = new LinkedBlockingQueue<byte[]>();
        var rtpAtB = new LinkedBlockingQueue<byte[]>();
        var eventsA = new LinkedBlockingQueue<MediaTransportEvent>();
        try (var a = MediaTransport.builder().networkStack(new IceLoopbackStack()).iceRole(IceRole.CONTROLLING)
                .eventListener(eventsA::add)
                .rtpReceiver((packet, _) -> rtpAtA.add(SrtpTransportTest.bytes(packet))).build();
             var b = MediaTransport.builder().networkStack(new IceLoopbackStack()).iceRole(IceRole.CONTROLLED)
                     .rtpReceiver((packet, _) -> rtpAtB.add(SrtpTransportTest.bytes(packet))).build()) {
            for (var transport : List.of(a, b)) {
                var agent = transport.iceAgent().orElseThrow();
                var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
                while (agent.gatheringState() != IceGatheringState.COMPLETE) {
                    assertTrue(System.nanoTime() < deadline, "gathering did not complete");
                    Thread.sleep(10);
                }
            }
            var agentA = a.iceAgent().orElseThrow();
            var agentB = b.iceAgent().orElseThrow();
            var failure = new AtomicReference<Throwable>();
            var other = Thread.ofVirtual().start(() -> {
                try {
                    b.establishPlain(agentA.localParameters(), agentA.localCandidates(), Duration.ofSeconds(20));
                } catch (Throwable throwable) {
                    failure.set(throwable);
                }
            });
            a.establishPlain(agentB.localParameters(), agentB.localCandidates(), Duration.ofSeconds(20));
            other.join(Duration.ofSeconds(20));
            assertNull(failure.get());
            var forward = SrtpTransportTest.rtp(0xA, 1, 100);
            a.sendRtp(ByteBuffer.wrap(forward));
            assertArrayEquals(forward, rtpAtB.poll(5, TimeUnit.SECONDS));
            var backward = SrtpTransportTest.rtp(0xB, 1, 100);
            b.sendRtp(ByteBuffer.wrap(backward));
            assertArrayEquals(backward, rtpAtA.poll(5, TimeUnit.SECONDS));
            assertInstanceOf(PlainRtpTransport.class, a.rtp().orElseThrow());
            assertEquals(new MediaTransportProtection.Plain(),
                    MediaTransportTest.next(eventsA, MediaTransportEvent.Established.class).protection());
        }
    }
}
