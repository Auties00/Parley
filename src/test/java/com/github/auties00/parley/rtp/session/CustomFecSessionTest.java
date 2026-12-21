package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import static com.github.auties00.parley.rtp.session.RtpSessionTest.VIDEO_SSRC;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.patterned;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.send;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.valueOf;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.values;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.video;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.videoReceiver;
import static com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.VIDEO;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A forward error correction scheme of the application's own ([FecConfig.Custom]) driven end to end through two RTP
/// sessions: an XOR parity packet per frame on a repair SSRC of its own rebuilds the one packet each frame loses,
/// byte for byte, while the session stamps the transport-wide sequence number and the send time as packets leave.
@DisplayName("custom FEC scheme")
class CustomFecSessionTest {
    private static final long REPAIR_SSRC = 3333;
    private static final int REPAIR_PAYLOAD_TYPE = 120;

    @Test
    @DisplayName("recovers one lost packet per frame from the scheme's parity on its own SSRC and payload type")
    void recoversLosses() throws Exception {
        var pair = new RtpSessionTest.Pair();
        var senderScheme = new XorParityScheme();
        var receiverScheme = new XorParityScheme();
        var stream = pair.left.createSendStream(video()
                .fec(new FecConfig.Custom(REPAIR_PAYLOAD_TYPE, REPAIR_SSRC, 100, senderScheme)).build());
        var rx = pair.receive(videoReceiver()
                .fec(new FecConfig.Custom(REPAIR_PAYLOAD_TYPE, REPAIR_SSRC, 0, receiverScheme)).build());
        // The second packet of every frame is lost
        pair.net.left.dropRtp = packet -> packet.ssrc() == VIDEO_SSRC && valueOf(packet) % 4 == 1;
        var sent = new ArrayList<ByteBuffer>();
        for (var frame = 0; frame < 3; frame++) {
            var payloads = new ArrayList<ByteBuffer>();
            for (var index = 0; index < 4; index++) {
                // Packets of different lengths, so the scheme rebuilds the length too
                var payload = patterned(frame * 4 + index, 40 + 13 * index);
                payloads.add(payload);
                sent.add(payload.duplicate());
            }
            send(stream, payloads, 3000L * frame, true, Map.of(), VIDEO);
            pair.net.deliver();
        }
        assertEquals(new TreeSet<>(List.of(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11)), new TreeSet<>(values(pair.received)));
        for (var packet : pair.received) {
            var value = valueOf(packet);
            assertArrayEquals(RtpSessionTest.TestBytes.of(sent.get(value)),
                    RtpSessionTest.TestBytes.of(packet.payload()), "packet " + value);
            assertEquals(96, packet.payloadType());
            assertEquals(VIDEO_SSRC, packet.ssrc());
        }
        var repairs = pair.net.left.sentRtp.stream().filter(packet -> packet.ssrc() == REPAIR_SSRC).toList();
        assertEquals(3, repairs.size(), "one parity packet per frame");
        assertTrue(repairs.stream().allMatch(packet -> packet.payloadType() == REPAIR_PAYLOAD_TYPE));
        assertEquals(List.of(0, 1, 2), repairs.stream().map(RtpPacket::sequence)
                .map(sequence -> (sequence - repairs.getFirst().sequence()) & 0xFFFF).toList());
        assertEquals(3, stream.statistics().fecPacketsSent());
        var statistics = rx.statistics();
        assertEquals(3, statistics.packetsRecovered());
        assertEquals(3, statistics.fecPacketsReceived());
        assertEquals(REPAIR_SSRC, statistics.fecSsrc().orElseThrow());
        assertEquals(1, senderScheme.encoders);
        assertEquals(1, receiverScheme.decoders);
        assertEquals(3, senderScheme.flushes);
    }

    @Test
    @DisplayName("feeds the decoder the media packets as protected, the values stamped at egress zeroed")
    void decoderSeesProtectedBytes() throws Exception {
        var pair = new RtpSessionTest.Pair();
        var protectedPackets = new ArrayList<byte[]>();
        var decoded = new ArrayList<byte[]>();
        var recording = new FecScheme() {
            @Override
            public Encoder newEncoder(long protectedSsrc, int protectionPercent) {
                return new Encoder() {
                    @Override
                    public void add(ByteBuffer packet, int offset, int length) {
                        var bytes = new byte[length];
                        packet.get(offset, bytes);
                        protectedPackets.add(bytes);
                    }

                    @Override
                    public void flush(Sink sink) {
                    }
                };
            }

            @Override
            public Decoder newDecoder(long protectedSsrc) {
                return new Decoder() {
                    @Override
                    public void addMedia(ByteBuffer packet, int offset, int length, Sink recovered) {
                        assertTrue(packet.hasArray() && !packet.isReadOnly(), "a writable heap buffer");
                        var bytes = new byte[length];
                        packet.get(offset, bytes);
                        decoded.add(bytes);
                    }

                    @Override
                    public void addRepair(ByteBuffer packet, int offset, int length, Sink recovered) {
                    }
                };
            }
        };
        var stream = pair.left.createSendStream(video()
                .fec(new FecConfig.Custom(REPAIR_PAYLOAD_TYPE, REPAIR_SSRC, 100, recording)).build());
        pair.receive(videoReceiver().fec(new FecConfig.Custom(REPAIR_PAYLOAD_TYPE, REPAIR_SSRC, 0, recording))
                .build());
        for (var frame = 0; frame < 2; frame++) {
            pair.net.clock.advanceMillis(33);
            send(stream, List.of(patterned(frame * 2, 50), patterned(frame * 2 + 1, 60)), 3000L * frame, true,
                    Map.of(), VIDEO);
            pair.net.deliver();
        }
        assertEquals(4, decoded.size());
        for (var index = 0; index < 4; index++) {
            assertArrayEquals(protectedPackets.get(index), decoded.get(index), "packet " + index);
        }
        // The wire carried non-zero stamps, which the decoder saw zeroed
        var wire = pair.net.left.sentRtp.getFirst();
        assertTrue(wire.extension(5).isPresent());
    }

    @Test
    @DisplayName("hands the decoder the whole repair packet, its RTP header before the payload and the payload "
            + "ending at the limit")
    void decoderSeesRepairHeader() throws Exception {
        var pair = new RtpSessionTest.Pair();
        var repairs = new ArrayList<long[]>();
        var scheme = new FecScheme() {
            @Override
            public Encoder newEncoder(long protectedSsrc, int protectionPercent) {
                return new Encoder() {
                    @Override
                    public void add(ByteBuffer packet, int offset, int length) {
                    }

                    @Override
                    public void flush(Sink sink) {
                        sink.accept(ByteBuffer.wrap(new byte[]{1, 2, 3, 4}), 0, 4);
                    }
                };
            }

            @Override
            public Decoder newDecoder(long protectedSsrc) {
                return new Decoder() {
                    @Override
                    public void addMedia(ByteBuffer packet, int offset, int length, Sink recovered) {
                    }

                    @Override
                    public void addRepair(ByteBuffer packet, int offset, int length, Sink recovered) {
                        // The RTP header starts at index 0: version, payload type, sequence, timestamp, SSRC
                        repairs.add(new long[]{offset, length, packet.limit(), (packet.get(0) & 0xC0) >>> 6,
                                packet.get(1) & 0x7F, packet.getShort(2) & 0xFFFF, packet.getInt(4) & 0xFFFFFFFFL,
                                packet.getInt(8) & 0xFFFFFFFFL, packet.get(offset), packet.get(offset + length - 1)});
                    }
                };
            }
        };
        var stream = pair.left.createSendStream(video()
                .fec(new FecConfig.Custom(REPAIR_PAYLOAD_TYPE, REPAIR_SSRC, 100, scheme)).build());
        pair.receive(videoReceiver().fec(new FecConfig.Custom(REPAIR_PAYLOAD_TYPE, REPAIR_SSRC, 0, scheme))
                .build());
        for (var frame = 0; frame < 2; frame++) {
            pair.net.clock.advanceMillis(33);
            send(stream, List.of(patterned(frame, 50)), 3000L * frame + 1234, true, Map.of(), VIDEO);
            pair.net.deliver();
        }
        var wire = pair.net.left.sentRtp.stream().filter(packet -> packet.ssrc() == REPAIR_SSRC).toList();
        assertEquals(2, repairs.size());
        for (var index = 0; index < 2; index++) {
            var repair = repairs.get(index);
            var sent = wire.get(index);
            assertEquals(sent.headerLength(), repair[0], "the payload follows the header");
            assertEquals(4, repair[1]);
            assertEquals(repair[0] + repair[1], repair[2], "the payload ends at the limit");
            assertEquals(2, repair[3], "RTP version 2");
            assertEquals(REPAIR_PAYLOAD_TYPE, repair[4]);
            assertEquals(sent.sequence(), repair[5]);
            assertEquals(3000L * index + 1234, repair[6], "the frame's timestamp");
            assertEquals(REPAIR_SSRC, repair[7]);
            assertEquals(1, repair[8]);
            assertEquals(4, repair[9]);
        }
    }

    @Test
    @DisplayName("drops a rebuilt packet that is not of the media SSRC, counting its repair packet as discarded")
    void rejectsForeignRebuilds() throws Exception {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).build();
        var scheme = new FecScheme() {
            @Override
            public Encoder newEncoder(long protectedSsrc, int protectionPercent) {
                throw new AssertionError("not sending");
            }

            @Override
            public Decoder newDecoder(long protectedSsrc) {
                return new Decoder() {
                    @Override
                    public void addMedia(ByteBuffer packet, int offset, int length, Sink recovered) {
                    }

                    @Override
                    public void addRepair(ByteBuffer packet, int offset, int length, Sink recovered) {
                        // A "rebuilt" packet of another SSRC, and one too short to be RTP
                        recovered.accept(TestRtp.packet(999, 7, 96), 0, 13);
                        recovered.accept(ByteBuffer.wrap(new byte[4]), 0, 4);
                    }
                };
            }
        };
        var rx = session.createReceiveStream(ReceiveStreamConfig.bySsrc(500, 96, 90_000)
                .fec(new FecConfig.Custom(REPAIR_PAYLOAD_TYPE, REPAIR_SSRC, 0, scheme)).build());
        var delivered = new ArrayList<Integer>();
        rx.setPacketReceiver(packet -> delivered.add(packet.sequence()));
        net.right.rtpReceiver.receive(TestRtp.packet(500, 1, 96), net.clock.nanos());
        net.right.rtpReceiver.receive(TestRtp.packet(REPAIR_SSRC, 1, REPAIR_PAYLOAD_TYPE), net.clock.nanos());
        assertEquals(List.of(1), delivered);
        var statistics = rx.statistics();
        assertEquals(0, statistics.packetsRecovered());
        assertEquals(2, statistics.fecPacketsDiscarded());
    }

    @Test
    @DisplayName("refuses a custom scheme on the media or RTX SSRC")
    void ownSsrc() {
        var scheme = new XorParityScheme();
        assertThrows(IllegalArgumentException.class, () -> video()
                .fec(new FecConfig.Custom(REPAIR_PAYLOAD_TYPE, VIDEO_SSRC, 100, scheme)).build());
        assertThrows(IllegalArgumentException.class, () -> video().rtx(RtpSessionTest.RTX_SSRC, 97)
                .fec(new FecConfig.Custom(REPAIR_PAYLOAD_TYPE, RtpSessionTest.RTX_SSRC, 100, scheme)).build());
        assertThrows(IllegalArgumentException.class, () -> new FecConfig.Custom(128, REPAIR_SSRC, 100, scheme));
        assertThrows(IllegalArgumentException.class, () -> new FecConfig.Custom(120, REPAIR_SSRC, 101, scheme));
    }

    @Test
    @DisplayName("creates a new encoder when the media SSRC changes, and keeps the repair SSRC's sequence numbers")
    void newEncoderOnSsrcChange() throws Exception {
        var net = new TestNetwork();
        var scheme = new XorParityScheme();
        var session = net.session(net.left, 10).extensions(RtpSessionTest.EXTENSIONS).build();
        var stream = session.createSendStream(video().feedback(Set.of())
                .fec(new FecConfig.Custom(REPAIR_PAYLOAD_TYPE, REPAIR_SSRC, 100, scheme)).build());
        send(stream, List.of(patterned(0, 30)), 0, true, Map.of(), VIDEO);
        // A peer packet on the media SSRC is a collision: the stream moves to a new SSRC
        RtpSessionMembershipTest.injectRtp(net, TestRtp.packet(VIDEO_SSRC, 1, 96));
        send(stream, List.of(patterned(1, 30)), 3000, true, Map.of(), VIDEO);
        assertTrue(stream.ssrc() != VIDEO_SSRC, "the stream moved");
        assertEquals(2, scheme.encoders);
        var repairs = net.left.sentRtp.stream().filter(packet -> packet.ssrc() == REPAIR_SSRC).toList();
        assertEquals(2, repairs.size());
        assertEquals((repairs.get(0).sequence() + 1) & 0xFFFF, repairs.get(1).sequence());
    }
}
