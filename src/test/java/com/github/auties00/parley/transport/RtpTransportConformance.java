package com.github.auties00.parley.transport;

import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.rtcp.PictureLossIndication;
import com.github.auties00.parley.rtp.session.CollisionPolicy;
import com.github.auties00.parley.rtp.session.KeyFrameMethod;
import com.github.auties00.parley.rtp.session.KeyFrameRequest;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler;
import com.github.auties00.parley.rtp.session.ReceiveStreamConfig;
import com.github.auties00.parley.rtp.session.RtpSession;
import com.github.auties00.parley.rtp.session.SendStreamConfig;
import com.github.auties00.parley.payload.PacketizedPayload;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The conformance kit of [RtpTransport]: runs a connected pair of transports through the buffer, routing, retirement
/// and lifecycle rules [CustomRtpTransport] states, then runs an [RtpSession] over them end to end. A subclass names
/// the transport by building the pair.
@Timeout(60)
abstract class RtpTransportConformance {
    /// How long a test waits for a packet the peer should deliver.
    private static final long WAIT_SECONDS = 10;

    /// Two transports, each delivering what the other sends, and what closes them.
    protected record Pair(RtpTransport left, RtpTransport right, AutoCloseable resources) {
    }

    private Pair pair;
    private final LinkedBlockingQueue<byte[]> rtpAtRight = new LinkedBlockingQueue<>();
    private final LinkedBlockingQueue<byte[]> rtcpAtRight = new LinkedBlockingQueue<>();

    /// {@return a connected pair of the transport under test}
    protected abstract Pair connect() throws Exception;

    /// {@return whether the transport refuses a retired SSRC, as one that keeps protection state per SSRC must}
    protected abstract boolean refusesRetiredSources();

    @BeforeEach
    void open() throws Exception {
        pair = connect();
        pair.right().setRtpReceiver((packet, _) -> rtpAtRight.add(SrtpTransportTest.bytes(packet)));
        pair.right().setRtcpReceiver((packet, _) -> rtcpAtRight.add(SrtpTransportTest.bytes(packet)));
    }

    @AfterEach
    void close() throws Exception {
        pair.left().close();
        pair.right().close();
        pair.resources().close();
    }

    private static byte[] poll(LinkedBlockingQueue<byte[]> queue) throws InterruptedException {
        var packet = queue.poll(WAIT_SECONDS, TimeUnit.SECONDS);
        assertNotNull(packet, "the peer delivered nothing");
        return packet;
    }

    @Test
    @DisplayName("delivers RTP to the RTP receiver and RTCP to the RTCP receiver, unchanged")
    void routes() throws Exception {
        var rtp = SrtpTransportTest.rtp(0x1111, 7, 100);
        var rtcp = SrtpTransportTest.senderReport(0x1111);
        pair.left().sendRtp(SrtpTransportTest.withTailroom(rtp, pair.left().protectionOverhead()));
        pair.left().sendRtcp(SrtpTransportTest.withTailroom(rtcp, pair.left().protectionOverhead()));
        assertArrayEquals(rtp, poll(rtpAtRight));
        assertArrayEquals(rtcp, poll(rtcpAtRight));
    }

    @Test
    @DisplayName("keeps a sent buffer's position and limit, and protects a read-only one from a copy")
    void buffers() throws Exception {
        var rtp = SrtpTransportTest.rtp(0x2222, 1, 64);
        var buffer = SrtpTransportTest.withTailroom(rtp, pair.left().protectionOverhead());
        var position = buffer.position();
        var limit = buffer.limit();
        pair.left().sendRtp(buffer);
        assertEquals(position, buffer.position());
        assertEquals(limit, buffer.limit());
        assertArrayEquals(rtp, poll(rtpAtRight));
        var next = SrtpTransportTest.rtp(0x2222, 2, 64);
        var original = next.clone();
        pair.left().sendRtp(ByteBuffer.wrap(next).asReadOnlyBuffer());
        assertArrayEquals(original, next);
        assertArrayEquals(original, poll(rtpAtRight));
    }

    @Test
    @DisplayName("leaves a retained packet's bytes, position and limit untouched")
    void retained() throws Exception {
        var rtp = SrtpTransportTest.rtp(0x3333, 9, 80);
        var buffer = SrtpTransportTest.withTailroom(rtp, 64);
        var before = buffer.array().clone();
        pair.left().sendRetainedRtp(buffer);
        assertArrayEquals(before, buffer.array());
        assertEquals(0, buffer.position());
        assertEquals(rtp.length, buffer.limit());
        assertArrayEquals(rtp, poll(rtpAtRight));
    }

    @Test
    @DisplayName("keeps the packets of one SSRC in order and reports a constant overhead")
    void order() throws Exception {
        var overhead = pair.left().protectionOverhead();
        assertTrue(overhead >= 0);
        for (var sequence = 0; sequence < 50; sequence++) {
            pair.left().sendRtp(SrtpTransportTest.withTailroom(SrtpTransportTest.rtp(0x4444, sequence, 20), overhead));
            assertEquals(overhead, pair.left().protectionOverhead());
        }
        for (var sequence = 0; sequence < 50; sequence++) {
            var packet = RtpPacket.parse(ByteBuffer.wrap(poll(rtpAtRight)));
            assertEquals(sequence, packet.sequence());
        }
        var statistics = pair.left().statistics();
        assertEquals(50, statistics.rtpPacketsSent());
    }

    @Test
    @DisplayName("refuses a retired SSRC when it keeps protection state per SSRC")
    void retire() throws Exception {
        var overhead = pair.left().protectionOverhead();
        pair.left().sendRtp(SrtpTransportTest.withTailroom(SrtpTransportTest.rtp(0x5555, 1, 20), overhead));
        poll(rtpAtRight);
        pair.left().retireSendSource(0x5555);
        if (refusesRetiredSources()) {
            assertThrows(java.io.IOException.class, () -> pair.left().sendRtp(
                    SrtpTransportTest.withTailroom(SrtpTransportTest.rtp(0x5555, 2, 20), overhead)));
            assertThrows(java.io.IOException.class, () -> pair.left().sendRtcp(
                    SrtpTransportTest.withTailroom(SrtpTransportTest.senderReport(0x5555), overhead)));
        }
        pair.left().sendRtp(SrtpTransportTest.withTailroom(SrtpTransportTest.rtp(0x6666, 1, 20), overhead));
        assertEquals(0x6666, RtpPacket.parse(ByteBuffer.wrap(poll(rtpAtRight))).ssrc());
        assertThrows(IllegalArgumentException.class, () -> pair.left().retireSendSource(-1));
    }

    @Test
    @DisplayName("refuses a send after close")
    void closed() {
        pair.left().close();
        pair.left().close();
        assertThrows(ClosedChannelException.class, () -> pair.left().sendRtp(
                SrtpTransportTest.withTailroom(SrtpTransportTest.rtp(0x7777, 1, 20), 64)));
    }

    @Test
    @DisplayName("carries an RTP session end to end: media both ways on fixed SSRCs, and RTCP feedback")
    void session() throws Exception {
        var received = new LinkedBlockingQueue<RtpPacket>();
        var returned = new LinkedBlockingQueue<RtpPacket>();
        var keyFrameRequests = new LinkedBlockingQueue<KeyFrameRequest>();
        var sender = RtpSession.builder(pair.left()).collisionPolicy(CollisionPolicy.fixedSsrcs()).build();
        var receiver = RtpSession.builder(pair.right()).collisionPolicy(CollisionPolicy.fixedSsrcs()).build();
        try {
            var stream = sender.createSendStream(SendStreamConfig.bySsrc(0xA0A0, 111, 48_000).build());
            receiver.createReceiveStream(ReceiveStreamConfig.bySsrc(0xA0A0, 111, 48_000).build(),
                    packet -> received.add(packet.copy()), _ -> { });
            var back = receiver.createSendStream(SendStreamConfig.bySsrc(0xB0B0, 96, 90_000)
                    .keyFrameRequestListener(keyFrameRequests::add).build());
            sender.createReceiveStream(ReceiveStreamConfig.bySsrc(0xB0B0, 96, 90_000).build(),
                    packet -> returned.add(packet.copy()), _ -> { });
            var payloads = new ArrayList<byte[]>();
            for (var index = 0; index < 20; index++) {
                var payload = new byte[40 + index];
                java.util.Arrays.fill(payload, (byte) index);
                payloads.add(payload);
                stream.send(List.of(PacketizedPayload.of(ByteBuffer.wrap(payload), true)), 960L * index,
                        OutgoingPacketScheduler.Priority.AUDIO);
            }
            for (var payload : payloads) {
                var packet = received.poll(WAIT_SECONDS, TimeUnit.SECONDS);
                assertNotNull(packet);
                assertEquals(0xA0A0, packet.ssrc());
                var body = new byte[packet.payloadLength()];
                packet.payload().get(body);
                assertArrayEquals(payload, body);
            }
            back.send(List.of(PacketizedPayload.of(ByteBuffer.wrap(new byte[500]), true)), 0,
                    OutgoingPacketScheduler.Priority.VIDEO);
            var packet = returned.poll(WAIT_SECONDS, TimeUnit.SECONDS);
            assertNotNull(packet);
            assertEquals(0xB0B0, packet.ssrc());
            assertEquals(500, packet.payloadLength());
            sender.sendRtcp(new PictureLossIndication(0xA0A0, 0xB0B0));
            var request = keyFrameRequests.poll(WAIT_SECONDS, TimeUnit.SECONDS);
            assertNotNull(request, "the receiving session saw no PLI");
            assertEquals(KeyFrameMethod.PLI, request.method());
        } finally {
            sender.close();
            receiver.close();
        }
    }
}
