package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.rtp.ExtensionLayout;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.extension.AudioLevel;
import com.github.auties00.parley.rtp.extension.FrameCounter;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionRegistry;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import com.github.auties00.parley.rtp.rtcp.Bye;
import com.github.auties00.parley.rtp.rtcp.SenderReport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Runs the framing and binding extension points end to end between two [RtpSession]s over [TestNetwork]: an
/// [ExtensionLayout] and a constant extension on the wire, a [com.github.auties00.parley.rtp.extension.CustomHeaderExtension]
/// decoded through its registry, a [SendTimeStamper] and the URI roles, streams bound by SSRC alone, and raw streams
/// with their raw routes.
@DisplayName("RTP session framing and binding without signaling")
class SessionFramingTest {
    private static final HexFormat HEX = HexFormat.of();

    /// The private one-byte profile the fixtures write.
    private static final int PROFILE = 0xDEBE;

    private static final ExtensionLayout LAYOUT = ExtensionLayout.RFC8285.withOneByteProfile(PROFILE)
            .withAlwaysWriteExtension(true);

    private static PacketizedPayload payload(int size, boolean marker, Map<URI, ByteBuffer> extensions) {
        var bytes = new byte[size];
        java.util.Arrays.fill(bytes, (byte) size);
        return new PacketizedPayload(ByteBuffer.wrap(bytes), marker, extensions);
    }

    /// {@return the bytes of `packet`'s header extension block, header included}
    private static String extensionBlock(RtpPacket packet) {
        var bytes = new byte[packet.headerLength() - RtpPacket.FIXED_HEADER_LENGTH - 4 * packet.csrcCount()];
        packet.buffer().get(RtpPacket.FIXED_HEADER_LENGTH + 4 * packet.csrcCount(), bytes);
        return HEX.formatHex(bytes);
    }

    @Nested
    @DisplayName("extension layout")
    class Layout {
        @Test
        @DisplayName("writes the private profile and an empty block, reads them back, and keeps elements over RTX")
        void privateProfile() throws Exception {
            var net = new TestNetwork();
            var codec = new FrameCounter.Codec();
            var map = HeaderExtensionMap.of(Map.of(5, FrameCounter.URI)).withLayout(LAYOUT)
                    .withRegistry(HeaderExtensionRegistry.of(codec));
            var sender = net.session(net.left, 10).collisionPolicy(CollisionPolicy.fixedSsrcs()).build();
            var receiver = net.session(net.right, 20).extensions(map).build();
            var stream = sender.createSendStream(SendStreamConfig.bySsrc(100, 96, 90_000).extensions(map)
                    .feedback(Set.of(FeedbackMechanism.NACK)).rtx(101, 97).build());
            var received = new ArrayList<RtpPacket>();
            var receive = receiver.createReceiveStream(ReceiveStreamConfig.bySsrc(100, 96, 90_000).rtxSsrc(101)
                    .rtxPayloadType(97, 96).extensions(map).feedback(Set.of(FeedbackMechanism.NACK)).build(),
                    packet -> received.add(packet.copy()), _ -> { });
            var counter = Map.of(FrameCounter.URI, new FrameCounter(0x0102).encode());
            stream.send(List.of(payload(20, true, counter)), 0, OutgoingPacketScheduler.Priority.VIDEO);
            var dropped = net.left.sentRtp.getLast().sequence();
            net.left.dropRtp = packet -> packet.ssrc() == 100 && packet.sequence() == ((dropped + 1) & 0xFFFF);
            stream.send(List.of(payload(21, true, counter)), 3000, OutgoingPacketScheduler.Priority.VIDEO);
            stream.send(List.of(payload(22, true, Map.of())), 6000, OutgoingPacketScheduler.Priority.VIDEO);
            net.deliver();

            var wire = net.left.sentRtp;
            assertEquals(PROFILE, wire.getFirst().extensionProfile());
            // the standard parse leaves the private block opaque, the layout reads its element
            assertFalse(wire.getFirst().hasExtensionElements());
            assertEquals("debe000151010200", extensionBlock(wire.getFirst()));
            assertEquals("debe0000", extensionBlock(wire.get(2)));
            assertEquals(Optional.of(new FrameCounter(0x0102)), map.decode(received.getFirst(), FrameCounter.URI));
            assertTrue(received.get(1).hasExtension());
            assertEquals(0, received.get(1).extensionCount());

            // the gap may already have been NACKed; a request of its own makes the repair certain
            if (received.size() < 3) {
                receive.requestRetransmission(List.of((dropped + 1) & 0xFFFF));
                net.deliver();
            }
            var rtx = RtpPacket.parse(wire.stream().filter(packet -> packet.ssrc() == 101).findFirst().orElseThrow()
                    .buffer(), LAYOUT);
            assertEquals(0x0102, rtx.extensionByte(5, 0) << 8 | rtx.extensionByte(5, 1));
            assertEquals(3, received.size());
            var restored = received.getLast();
            assertEquals((dropped + 1) & 0xFFFF, restored.sequence());
            assertEquals(Optional.of(new FrameCounter(0x0102)), map.decode(restored, FrameCounter.URI));
            assertEquals(2, codec.parses);
            sender.close();
            receiver.close();
        }

        @Test
        @DisplayName("writes a constant extension on every packet in place of the stream's elements")
        void constant() throws Exception {
            var net = new TestNetwork();
            var block = "debe000130010000";
            var sending = HeaderExtensionMap.of(Map.of(3, HeaderExtensionUris.AUDIO_LEVEL,
                    9, HeaderExtensionUris.TRANSPORT_WIDE_CC)).withConstantExtension(ByteBuffer.wrap(HEX.parseHex(block)));
            var receiving = HeaderExtensionMap.of(Map.of(3, HeaderExtensionUris.AUDIO_LEVEL))
                    .withLayout(ExtensionLayout.RFC8285.withOneByteProfile(PROFILE));
            var sender = net.session(net.left, 10).build();
            var receiver = net.session(net.right, 20).extensions(receiving).build();
            var stream = sender.createSendStream(SendStreamConfig.bySsrc(200, 111, 48_000).extensions(sending).build());
            var received = new ArrayList<RtpPacket>();
            receiver.createReceiveStream(ReceiveStreamConfig.bySsrc(200, 111, 48_000).extensions(receiving).build(),
                    packet -> received.add(packet.copy()), _ -> { });
            for (var index = 0; index < 3; index++) {
                stream.send(List.of(payload(30, true, Map.of(HeaderExtensionUris.AUDIO_LEVEL,
                        new AudioLevel(false, 40).encode()))), 960L * index, OutgoingPacketScheduler.Priority.AUDIO);
            }
            net.deliver();
            assertEquals(3, net.left.sentRtp.size());
            for (var packet : net.left.sentRtp) {
                assertEquals(block, extensionBlock(packet));
                assertEquals(30, packet.payloadLength());
            }
            assertEquals(3, received.size());
            assertEquals(Optional.of(new AudioLevel(false, 1)),
                    receiving.decode(received.getFirst(), HeaderExtensionUris.AUDIO_LEVEL));
            sender.close();
            receiver.close();
        }
    }

    @Nested
    @DisplayName("send-time stamping")
    class Stamping {
        /// A stamper that writes the send time in microseconds and records each call.
        static final class MicrosStamper implements SendTimeStamper {
            final List<String> reserved = new ArrayList<>();
            final List<Boolean> retransmissions = new ArrayList<>();
            final List<Long> ssrcs = new ArrayList<>();
            final List<Integer> sequences = new ArrayList<>();

            @Override
            public int reservedLength(boolean frameStart, boolean keyFrame) {
                reserved.add(frameStart + "/" + keyFrame);
                return 4;
            }

            @Override
            public void stamp(ByteBuffer packet, int offset, int length, long ssrc, int sequence, long sendNanos,
                              boolean retransmission) {
                assertEquals(4, length);
                packet.putInt(offset, (int) (sendNanos / 1_000));
                ssrcs.add(ssrc);
                sequences.add(sequence);
                retransmissions.add(retransmission);
            }
        }

        @Test
        @DisplayName("stamps its element at egress, again on an RTX copy, never on a media-SSRC resend")
        void stamps() throws Exception {
            var net = new TestNetwork();
            var stampUri = URI.create("urn:example:params:rtp-hdrext:send-micros");
            var sequenceUri = URI.create("urn:example:params:rtp-hdrext:transport-sequence");
            var map = HeaderExtensionMap.of(Map.of(4, stampUri, 9, sequenceUri)).withTransportSequenceUri(sequenceUri)
                    .withStampedUri(stampUri);
            var arrivals = new ArrayList<PacketArrival>();
            var sender = net.session(net.left, 10).build();
            var receiver = net.session(net.right, 20).extensions(map).arrivalObserver(arrivals::add).build();
            var stamper = new MicrosStamper();
            var withRtx = sender.createSendStream(SendStreamConfig.bySsrc(300, 96, 90_000).extensions(map)
                    .feedback(Set.of(FeedbackMechanism.NACK)).rtx(301, 97).stamper(stamper).build());
            var receive = receiver.createReceiveStream(ReceiveStreamConfig.bySsrc(300, 96, 90_000).rtxSsrc(301)
                    .rtxPayloadType(97, 96).extensions(map).feedback(Set.of(FeedbackMechanism.NACK)).build());
            withRtx.send(List.of(payload(10, false, Map.of()), payload(11, true, Map.of())), 0,
                    OutgoingPacketScheduler.Priority.VIDEO, RtpSendStream.FrameInfo.of(true));
            assertEquals(List.of("true/true", "false/true"), stamper.reserved);
            var first = net.left.sentRtp.getFirst();
            // the stamped element is first in the block, then the transport-wide sequence number
            assertEquals(4, first.extensionId(0));
            assertEquals(net.clock.nanos() / 1_000, first.extensionValue(0).getInt(0) & 0xFFFFFFFFL);
            assertEquals(List.of(false, false), stamper.retransmissions);
            net.deliver();
            assertEquals(2, arrivals.size());
            assertEquals(0, arrivals.getFirst().transportSequence().orElseThrow());
            assertEquals(1, arrivals.getLast().transportSequence().orElseThrow());

            net.clock.advanceMillis(40);
            receive.requestRetransmission(List.of(first.sequence()));
            net.deliver();
            var rtx = net.left.sentRtp.getLast();
            assertEquals(301, rtx.ssrc());
            assertEquals(net.clock.nanos() / 1_000, rtx.extensionValue(0).getInt(0) & 0xFFFFFFFFL);
            assertEquals(List.of(false, false, true), stamper.retransmissions);
            assertEquals(301L, stamper.ssrcs.getLast());
            assertEquals(rtx.sequence(), stamper.sequences.getLast());

            var plain = new MicrosStamper();
            var withoutRtx = sender.createSendStream(SendStreamConfig.bySsrc(400, 96, 90_000).extensions(map)
                    .feedback(Set.of(FeedbackMechanism.NACK)).stamper(plain).build());
            var plainReceive = receiver.createReceiveStream(ReceiveStreamConfig.bySsrc(400, 96, 90_000)
                    .extensions(map).feedback(Set.of(FeedbackMechanism.NACK)).build());
            withoutRtx.send(List.of(payload(12, true, Map.of())), 0, OutgoingPacketScheduler.Priority.VIDEO);
            net.deliver();
            var original = net.left.sentRtp.getLast();
            net.clock.advanceMillis(40);
            plainReceive.requestRetransmission(List.of(original.sequence()));
            net.deliver();
            var resent = net.left.sentRtp.getLast();
            assertEquals(original.sequence(), resent.sequence());
            assertArrayEquals(bytes(original.buffer()), bytes(resent.buffer()));
            assertEquals(1, plain.retransmissions.size());
            sender.close();
            receiver.close();
        }

        @Test
        @DisplayName("keeps the stamped element zero in the repair data, so a packet FEC recovers is intact")
        void recovered() throws Exception {
            var net = new TestNetwork();
            var stampUri = URI.create("urn:example:params:rtp-hdrext:send-micros");
            var map = HeaderExtensionMap.of(Map.of(4, stampUri)).withStampedUri(stampUri);
            var sender = net.session(net.left, 10).build();
            var receiver = net.session(net.right, 20).extensions(map).build();
            var fec = new FecConfig.Ulpfec(100, 101, 100);
            var stream = sender.createSendStream(SendStreamConfig.bySsrc(800, 96, 90_000).extensions(map).fec(fec)
                    .stamper(new MicrosStamper()).build());
            var rx = receiver.createReceiveStream(ReceiveStreamConfig.bySsrc(800, 96, 90_000).redPayloadType(100)
                    .fec(fec).extensions(map).build());
            var delivered = new java.util.TreeMap<Integer, RtpPacket>();
            rx.setPacketReceiver(packet -> delivered.put(packet.sequence(), packet.copy()));
            var sent = new java.util.concurrent.atomic.AtomicInteger();
            net.left.dropRtp = packet -> packet.ssrc() == 800 && sent.incrementAndGet() == 2;
            var payloads = new ArrayList<PacketizedPayload>();
            for (var index = 0; index < 4; index++) {
                payloads.add(payload(100 + index, index == 3, Map.of()));
            }
            stream.send(payloads, 0, OutgoingPacketScheduler.Priority.VIDEO);
            net.deliver();
            assertEquals(1, rx.statistics().packetsRecovered());
            assertEquals(4, delivered.size());
            var sizes = new ArrayList<Integer>();
            for (var packet : delivered.values()) {
                sizes.add(packet.payloadLength());
                var payload = new byte[packet.payloadLength()];
                packet.payload().get(payload);
                for (var value : payload) {
                    assertEquals((byte) payload.length, value);
                }
            }
            assertEquals(List.of(100, 101, 102, 103), sizes);
            var recovered = new ArrayList<>(delivered.values()).get(1);
            assertEquals(0, recovered.extensionValue(0).getInt(0));
            assertEquals(net.clock.nanos() / 1_000, new ArrayList<>(delivered.values()).get(0).extensionValue(0)
                    .getInt(0));
            sender.close();
            receiver.close();
        }

        @Test
        @DisplayName("refuses a stamper without a negotiated stamped URI or over a constant extension, and roles "
                + "that collide or name a stream identifier")
        void validation() {
            var stampUri = URI.create("urn:example:params:rtp-hdrext:send-micros");
            var map = HeaderExtensionMap.of(Map.of(1, HeaderExtensionUris.TRANSPORT_WIDE_CC, 4, stampUri));
            var stamper = new MicrosStamper();
            assertThrows(IllegalArgumentException.class, () -> SendStreamConfig.bySsrc(1, 96, 90_000).extensions(map)
                    .stamper(stamper).build());
            assertThrows(IllegalArgumentException.class, () -> SendStreamConfig.bySsrc(1, 96, 90_000)
                    .extensions(HeaderExtensionMap.empty().withStampedUri(stampUri)).stamper(stamper).build());
            assertThrows(IllegalArgumentException.class,
                    () -> map.withStampedUri(HeaderExtensionUris.TRANSPORT_WIDE_CC));
            assertThrows(IllegalArgumentException.class, () -> map.withStampedUri(HeaderExtensionUris.MID));
            assertThrows(IllegalArgumentException.class,
                    () -> map.withStampedUri(stampUri).withSendTimeUri(stampUri));
            // The constant block's first element has the stamped id, which a stamper would overwrite
            var constant = ByteBuffer.wrap(new byte[]{(byte) 0xBE, (byte) 0xDE, 0, 1, 0x40, 1, 0, 0});
            assertThrows(IllegalArgumentException.class, () -> SendStreamConfig.bySsrc(1, 96, 90_000)
                    .extensions(map.withStampedUri(stampUri).withConstantExtension(constant)).stamper(stamper).build());
            for (var identifier : List.of(HeaderExtensionUris.MID, HeaderExtensionUris.RTP_STREAM_ID,
                    HeaderExtensionUris.REPAIRED_RTP_STREAM_ID)) {
                assertThrows(IllegalArgumentException.class, () -> map.withStampedUri(identifier));
                assertThrows(IllegalArgumentException.class, () -> map.withTransportSequenceUri(identifier));
                assertThrows(IllegalArgumentException.class, () -> map.withSendTimeUri(identifier));
            }
            assertEquals(stamper, SendStreamConfig.bySsrc(1, 96, 90_000).extensions(map.withStampedUri(stampUri))
                    .stamper(stamper).build().stamper());
            assertEquals(SendTimeStamper.NONE, SendStreamConfig.bySsrc(1, 96, 90_000).build().stamper());
        }
    }

    @Nested
    @DisplayName("binding by SSRC")
    class BySsrc {
        @Test
        @DisplayName("receives several payload types of one fixed SSRC with neither MID nor RID")
        void severalPayloadTypes() throws Exception {
            var net = new TestNetwork();
            var sender = net.session(net.left, 10).collisionPolicy(CollisionPolicy.fixedSsrcs()).build();
            var receiver = net.session(net.right, 20).collisionPolicy(CollisionPolicy.fixedSsrcs()).build();
            var stream = sender.createSendStream(SendStreamConfig.bySsrc(500, 111, 48_000).alternative(9, 8_000)
                    .build());
            var received = new ArrayList<Integer>();
            receiver.createReceiveStream(ReceiveStreamConfig.bySsrc(500, 111, 48_000).payloadType(9, 8_000).build(),
                    packet -> received.add(packet.payloadType()), _ -> { });
            stream.send(List.of(payload(20, true, Map.of())), 0, OutgoingPacketScheduler.Priority.AUDIO);
            stream.send(List.of(payload(20, true, Map.of())), 160, OutgoingPacketScheduler.Priority.AUDIO,
                    RtpSendStream.FrameInfo.DELTA, 9);
            stream.send(List.of(payload(20, true, Map.of())), 1920, OutgoingPacketScheduler.Priority.AUDIO);
            net.deliver();
            assertEquals(List.of(111, 9, 111), received);
            for (var packet : net.left.sentRtp) {
                assertFalse(packet.hasExtension());
                assertEquals(500, packet.ssrc());
            }
            assertEquals("", stream.config().mid());
            assertThrows(IllegalArgumentException.class, () -> SendStreamConfig.bySsrc(1, 96, 90_000)
                    .extensions(HeaderExtensionMap.of(Map.of(1, HeaderExtensionUris.MID))).build());
            sender.close();
            receiver.close();
        }
    }

    @Nested
    @DisplayName("raw streams")
    class Raw {
        @Test
        @DisplayName("sends clockless packets that a raw route takes ahead of every receive stream")
        void routed() throws Exception {
            var net = new TestNetwork();
            var sender = net.session(net.left, 10).build();
            var receiver = net.session(net.right, 20).build();
            var raw = sender.createRawStream(RawStreamConfig.builder(600).timestamp(0x1234).build());
            var streamed = new ArrayList<RtpPacket>();
            receiver.createReceiveStream(ReceiveStreamConfig.bySsrc(600, 95, 90_000).build(),
                    packet -> streamed.add(packet.copy()), _ -> { });
            var routed = new ArrayList<byte[]>();
            receiver.routeRaw(95, (packet, _) -> {
                var bytes = new byte[packet.remaining()];
                packet.duplicate().get(bytes);
                routed.add(bytes);
            });
            for (var index = 0; index < 3; index++) {
                raw.send(95, ByteBuffer.wrap(new byte[]{(byte) index, 1, 2}), index == 2);
                net.clock.advanceMillis(20);
            }
            net.deliver();
            assertEquals(3, routed.size());
            assertTrue(streamed.isEmpty());
            var sequences = new ArrayList<Integer>();
            for (var bytes : routed) {
                var packet = RtpPacket.parse(ByteBuffer.wrap(bytes));
                assertEquals(0x1234, packet.timestamp());
                assertEquals(600, packet.ssrc());
                assertEquals(95, packet.payloadType());
                sequences.add(packet.sequence());
            }
            assertEquals(List.of(sequences.getFirst(), (sequences.getFirst() + 1) & 0xFFFF,
                    (sequences.getFirst() + 2) & 0xFFFF), sequences);
            assertTrue(sender.sendStreams().isEmpty());
            assertEquals(3, raw.statistics().packetsSent());

            net.clock.advanceMillis(10_000);
            sender.tick();
            assertTrue(net.left.sentRtcpOf(SenderReport.class).stream().noneMatch(report -> report.ssrc() == 600));

            receiver.unrouteRaw(95);
            raw.send(95, ByteBuffer.wrap(new byte[]{7}), true);
            net.deliver();
            assertEquals(3, routed.size());
            assertEquals(1, streamed.size());
            assertEquals(0x1234, streamed.getFirst().timestamp());

            sender.removeRawStream(raw);
            assertTrue(net.left.sentRtcpOf(Bye.class).stream().anyMatch(bye -> bye.ssrcs().contains(600L)));
            assertThrows(IllegalArgumentException.class, () -> receiver.routeRaw(128, (_, _) -> { }));
            sender.close();
            receiver.close();
        }

        @Test
        @DisplayName("refuses an SSRC a send stream uses, and the MID extension")
        void validation() {
            var net = new TestNetwork();
            var session = net.session(net.left, 10).build();
            session.createSendStream(SendStreamConfig.bySsrc(700, 96, 90_000).build());
            assertThrows(IllegalArgumentException.class,
                    () -> session.createRawStream(RawStreamConfig.builder(700).build()));
            assertThrows(IllegalArgumentException.class, () -> RawStreamConfig.builder(1)
                    .extensions(HeaderExtensionMap.of(Map.of(1, HeaderExtensionUris.MID))).build());
            assertThrows(IllegalArgumentException.class, () -> RawStreamConfig.builder(1).timestamp(-1).build());
            session.close();
        }
    }

    private static byte[] bytes(ByteBuffer buffer) {
        var out = new byte[buffer.remaining()];
        buffer.duplicate().get(out);
        return out;
    }
}
