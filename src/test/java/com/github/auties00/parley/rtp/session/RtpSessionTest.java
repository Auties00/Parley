package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.diagnostics.JfrCapture;
import com.github.auties00.parley.rtp.NtpTime;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import com.github.auties00.parley.rtp.extension.Mid;
import com.github.auties00.parley.rtp.rtcp.Bye;
import com.github.auties00.parley.rtp.rtcp.ExtendedReport;
import com.github.auties00.parley.rtp.rtcp.FullIntraRequest;
import com.github.auties00.parley.rtp.rtcp.Nack;
import com.github.auties00.parley.rtp.rtcp.PictureLossIndication;
import com.github.auties00.parley.rtp.rtcp.ReceiverReport;
import com.github.auties00.parley.rtp.rtcp.ReceptionReport;
import com.github.auties00.parley.rtp.rtcp.Remb;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import com.github.auties00.parley.rtp.rtcp.SenderReport;
import com.github.auties00.parley.rtp.rtcp.SourceDescription;
import com.github.auties00.parley.rtp.rtcp.TransportFeedback;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.lang.management.ManagementFactory;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

import static com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.AUDIO;
import static com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.VIDEO;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Drives two sessions against each other over the in-memory [TestNetwork] with a manual clock: the send path and
/// its stamping, NACK and RTX loops, RED and FEC recovery under loss, RTCP reports and round-trip times, key frame
/// requests, simulcast demultiplexing and the scheduler and observer hooks.
@DisplayName("RTP session")
class RtpSessionTest {
    static final HeaderExtensionMap EXTENSIONS = HeaderExtensionMap.of(Map.of(1, HeaderExtensionUris.MID,
            2, HeaderExtensionUris.RTP_STREAM_ID, 3, HeaderExtensionUris.REPAIRED_RTP_STREAM_ID,
            4, HeaderExtensionUris.TRANSPORT_WIDE_CC, 5, HeaderExtensionUris.ABS_SEND_TIME));
    static final long VIDEO_SSRC = 1111;
    static final long RTX_SSRC = 2222;

    static SendStreamConfig.Builder video() {
        return SendStreamConfig.builder("v", VIDEO_SSRC, 96, 90_000).extensions(EXTENSIONS);
    }

    static ReceiveStreamConfig.Builder videoReceiver() {
        return ReceiveStreamConfig.builder(96, 90_000).mid("v").extensions(EXTENSIONS);
    }

    static ByteBuffer payload(int value) {
        return ByteBuffer.wrap(new byte[]{(byte) value, (byte) (value >> 8), 42});
    }

    /// Sends payloads as one frame, the marker on the last one.
    static void send(RtpSendStream stream, List<ByteBuffer> payloads, long timestamp, boolean marker,
                     Map<java.net.URI, ByteBuffer> extensions, OutgoingPacketScheduler.Priority priority)
            throws java.io.IOException {
        var list = new ArrayList<PacketizedPayload>();
        for (var i = 0; i < payloads.size(); i++) {
            list.add(new PacketizedPayload(payloads.get(i), marker && i == payloads.size() - 1, extensions));
        }
        stream.send(list, timestamp, priority);
    }

    /// {@return a payload of `size` bytes starting with `value` as [#payload(int)] does, the rest a pattern of it, so
    /// a payload rebuilt from the wrong bytes shows}
    static ByteBuffer patterned(int value, int size) {
        var bytes = new byte[size];
        bytes[0] = (byte) value;
        bytes[1] = (byte) (value >> 8);
        for (var index = 2; index < bytes.length; index++) {
            bytes[index] = (byte) (value * 7 + index);
        }
        return ByteBuffer.wrap(bytes);
    }

    static int valueOf(RtpPacket packet) {
        var payload = packet.payload();
        return (payload.get(0) & 0xFF) | (payload.get(1) & 0xFF) << 8;
    }

    static List<Integer> values(List<RtpPacket> packets) {
        var out = new ArrayList<Integer>();
        for (var packet : packets) {
            out.add(valueOf(packet));
        }
        return out;
    }

    /// Two connected sessions, the left one sending and the right one receiving.
    static final class Pair {
        final TestNetwork net = new TestNetwork();
        final RtpSession left;
        final RtpSession right;
        final List<RtpPacket> received = new ArrayList<>();

        Pair(RtcpConfig rtcp) {
            left = net.session(net.left, 10).extensions(EXTENSIONS).rtcp(rtcp).build();
            right = net.session(net.right, 20).extensions(EXTENSIONS).rtcp(rtcp).build();
        }

        Pair() {
            this(RtcpConfig.webrtc());
        }

        RtpReceiveStream receive(ReceiveStreamConfig config) {
            var stream = right.createReceiveStream(config);
            stream.setPacketReceiver(packet -> received.add(packet.copy()));
            return stream;
        }
    }

    @Nested
    @DisplayName("send path")
    class SendPath {
        @Test
        @DisplayName("writes MID, RID and stamped transport-wide sequence numbers and send times")
        void extensions() throws Exception {
            var pair = new Pair();
            var sent = new ArrayList<int[]>();
            var observed = new TestObserver();
            var left = pair.net.session(pair.net.left, 10).extensions(EXTENSIONS).feedbackObserver(observed).build();
            var stream = left.createSendStream(video().rid("h").build());
            pair.net.clock.advanceMillis(500);
            send(stream, List.of(payload(1), payload(2)), 90_000, true, Map.of(), VIDEO);
            for (var packet : pair.net.left.sentRtp) {
                assertEquals("v", Mid.parse(packet.extension(1).orElseThrow()).value());
                assertEquals("h", new String(TestBytes.of(packet.extension(2).orElseThrow())));
                sent.add(new int[]{packet.extension(4).orElseThrow().getShort(0) & 0xFFFF, packet.sequence()});
                assertEquals(com.github.auties00.parley.rtp.extension.AbsSendTime.ofNanos(pair.net.clock.nanos())
                        .value(), com.github.auties00.parley.rtp.extension.AbsSendTime.parse(
                        packet.extension(5).orElseThrow()).value());
            }
            assertEquals(0, sent.get(0)[0]);
            assertEquals(1, sent.get(1)[0]);
            assertEquals((sent.get(0)[1] + 1) & 0xFFFF, sent.get(1)[1]);
            assertFalse(pair.net.left.sentRtp.get(0).marker());
            assertTrue(pair.net.left.sentRtp.get(1).marker());
            assertEquals(List.of(0, 1), observed.sequences);
            var statistics = stream.statistics();
            assertEquals(2, statistics.packetsSent());
            assertEquals(6, statistics.bytesSent());
        }

        @Test
        @DisplayName("stops writing MID and RID on the media SSRC once the peer reports on it, keeping them on RTX")
        void midUntilAcknowledged() throws Exception {
            var pair = new Pair();
            var stream = pair.left.createSendStream(video().rid("h").rtx(RTX_SSRC, 97)
                    .feedback(Set.of(FeedbackMechanism.NACK)).build());
            pair.receive(videoReceiver().rid("h").rtxPayloadType(97, 96).feedback(Set.of(FeedbackMechanism.NACK))
                    .build());
            send(stream, List.of(payload(1)), 0, true, Map.of(), VIDEO);
            pair.net.deliver();
            var first = pair.net.left.sentRtp.getLast();
            assertTrue(first.extension(1).isPresent() && first.extension(2).isPresent());
            RtpSessionMembershipTest.injectRtcp(pair.net, new ReceiverReport(20,
                    List.of(new ReceptionReport(VIDEO_SSRC, 0, 0, first.sequence(), 0, 0, 0))));
            send(stream, List.of(payload(2)), 3000, true, Map.of(), VIDEO);
            var acknowledged = pair.net.left.sentRtp.getLast();
            assertTrue(acknowledged.extension(1).isEmpty(), "MID after the receiver report");
            assertTrue(acknowledged.extension(2).isEmpty(), "RID after the receiver report");
            pair.net.deliver();
            assertEquals(List.of(1, 2), values(pair.received), "the bound SSRC routes without the MID");
            RtpSessionMembershipTest.injectRtcp(pair.net, new Nack(20, VIDEO_SSRC, List.of(acknowledged.sequence())));
            var rtx = pair.net.left.sentRtp.getLast();
            assertEquals(RTX_SSRC, rtx.ssrc());
            assertEquals("v", Mid.parse(rtx.extension(1).orElseThrow()).value());
            assertEquals("h", new String(TestBytes.of(rtx.extension(3).orElseThrow())));
        }

        @Test
        @DisplayName("stamps transport-wide sequence numbers in the order a pacer releases packets")
        void pacedOrder() throws Exception {
            var net = new TestNetwork();
            var queued = new ArrayList<Map.Entry<ByteBuffer, OutgoingPacketScheduler.PacketSink>>();
            OutgoingPacketScheduler pacer = (packet, priority, ssrc, sink) -> queued.add(Map.entry(packet, sink));
            var session = net.session(net.left, 10).extensions(EXTENSIONS).scheduler(pacer).build();
            var audio = session.createSendStream(SendStreamConfig.builder("a", 5, 111, 48_000)
                    .extensions(EXTENSIONS).build());
            var video = session.createSendStream(video().build());
            send(video, List.of(payload(1)), 0, true, Map.of(), VIDEO);
            send(audio, List.of(payload(2)), 0, false, Map.of(), AUDIO);
            assertTrue(net.left.sentRtp.isEmpty());
            for (var i = queued.size() - 1; i >= 0; i--) {
                queued.get(i).getValue().send(queued.get(i).getKey());
            }
            assertEquals(5, net.left.sentRtp.get(0).ssrc());
            assertEquals(0, net.left.sentRtp.get(0).extension(4).orElseThrow().getShort(0));
            assertEquals(1, net.left.sentRtp.get(1).extension(4).orElseThrow().getShort(0));
        }

        @Test
        @DisplayName("sends payloads with their own markers and extension values")
        void ownMarkers() throws Exception {
            var pair = new Pair();
            var withLevel = EXTENSIONS.entries().entrySet().stream()
                    .collect(java.util.stream.Collectors.toMap(Map.Entry::getKey, Map.Entry::getValue));
            withLevel.put(6, HeaderExtensionUris.AUDIO_LEVEL);
            var stream = pair.left.createSendStream(video().extensions(HeaderExtensionMap.of(withLevel)).build());
            stream.send(List.of(new PacketizedPayload(payload(1), true,
                            Map.of(HeaderExtensionUris.AUDIO_LEVEL, ByteBuffer.wrap(new byte[]{9}),
                                    HeaderExtensionUris.PLAYOUT_DELAY, ByteBuffer.wrap(new byte[3]))),
                    PacketizedPayload.of(payload(2), false)), 0, VIDEO);
            assertTrue(pair.net.left.sentRtp.get(0).marker());
            assertEquals(9, pair.net.left.sentRtp.get(0).extension(6).orElseThrow().get(0));
            assertFalse(pair.net.left.sentRtp.get(1).marker());
            assertTrue(pair.net.left.sentRtp.get(1).extension(6).isEmpty());
        }

        @Test
        @DisplayName("writes an extension value whole after code read the payload's value before the send")
        void extensionReadBeforeSend() throws Exception {
            var pair = new Pair();
            var withLevel = new java.util.HashMap<>(EXTENSIONS.entries());
            withLevel.put(6, HeaderExtensionUris.AUDIO_LEVEL);
            var stream = pair.left.createSendStream(video().extensions(HeaderExtensionMap.of(withLevel)).build());
            var payload = new PacketizedPayload(payload(1), true,
                    Map.of(HeaderExtensionUris.AUDIO_LEVEL, ByteBuffer.wrap(new byte[]{9})));
            // A relative read, as an inspecting packetizer or a logger would make
            assertEquals(9, payload.extensions().get(HeaderExtensionUris.AUDIO_LEVEL).get());
            stream.send(List.of(payload), 0, VIDEO);
            var level = pair.net.left.sentRtp.getFirst().extension(6);
            assertTrue(level.isPresent(), "the extension was dropped");
            assertEquals(1, level.get().remaining());
            assertEquals(9, level.get().get(0));
        }

        @ParameterizedTest
        @ValueSource(strings = {"mixed", "one-byte", "two-byte"})
        @DisplayName("keeps one extension form per stream unless a=extmap-allow-mixed was negotiated")
        void extensionForms(String mode) throws Exception {
            var pair = new Pair();
            var ids = new java.util.HashMap<>(EXTENSIONS.entries());
            ids.put(7, HeaderExtensionUris.ABS_CAPTURE_TIME);
            if (mode.equals("two-byte")) {
                ids.put(8, HeaderExtensionUris.DEPENDENCY_DESCRIPTOR);
            }
            var map = HeaderExtensionMap.of(ids).withAllowMixed(mode.equals("mixed"));
            var stream = pair.left.createSendStream(video().extensions(map).build());
            // A 20-byte value needs the two-byte form; the next packet carries only short values
            stream.send(List.of(new PacketizedPayload(payload(1), true,
                    Map.of(HeaderExtensionUris.ABS_CAPTURE_TIME, ByteBuffer.wrap(new byte[20])))), 0, VIDEO);
            send(stream, List.of(payload(2)), 3000, true, Map.of(), VIDEO);
            var first = pair.net.left.sentRtp.get(0);
            var second = pair.net.left.sentRtp.get(1);
            var oneByte = com.github.auties00.parley.rtp.RtpPacket.ONE_BYTE_PROFILE;
            var twoByte = com.github.auties00.parley.rtp.RtpPacket.TWO_BYTE_PROFILE;
            switch (mode) {
                case "mixed" -> {
                    assertEquals(twoByte, first.extensionProfile() & 0xFFF0);
                    assertEquals(20, first.extension(7).orElseThrow().remaining());
                    assertEquals(oneByte, second.extensionProfile());
                }
                case "one-byte" -> {
                    assertEquals(oneByte, first.extensionProfile());
                    assertTrue(first.extension(7).isEmpty(), "a value the one-byte form cannot carry is left out");
                    assertEquals(oneByte, second.extensionProfile());
                }
                default -> {
                    assertEquals(twoByte, first.extensionProfile() & 0xFFF0);
                    assertEquals(twoByte, second.extensionProfile() & 0xFFF0);
                    assertTrue(second.extension(1).isPresent(), "the mid in the two-byte form");
                }
            }
        }

        @Test
        @DisplayName("sends a three-layer video layers allocation, longer than 16 bytes, without a=extmap-allow-mixed")
        void longLayersAllocation() throws Exception {
            var pair = new Pair();
            var ids = new java.util.HashMap<>(EXTENSIONS.entries());
            ids.put(9, HeaderExtensionUris.VIDEO_LAYERS_ALLOCATION);
            var stream = pair.left.createSendStream(video().extensions(HeaderExtensionMap.of(ids)).build());
            var allocation = new com.github.auties00.parley.rtp.extension.VideoLayersAllocation(0, List.of(
                    layer(0, 320, 180), layer(1, 640, 360), layer(2, 1280, 720)));
            assertTrue(allocation.encodedLength() > 16);
            stream.send(List.of(new PacketizedPayload(payload(1), true,
                    Map.of(HeaderExtensionUris.VIDEO_LAYERS_ALLOCATION, allocation.encode()))), 0, VIDEO);
            var sent = pair.net.left.sentRtp.getFirst();
            assertEquals(allocation, com.github.auties00.parley.rtp.extension.VideoLayersAllocation.parse(
                    sent.extension(9).orElseThrow()));
        }

        private static com.github.auties00.parley.rtp.extension.VideoLayersAllocation.SpatialLayer layer(int stream,
                                                                                                       int width,
                                                                                                       int height) {
            return new com.github.auties00.parley.rtp.extension.VideoLayersAllocation.SpatialLayer(stream, 0,
                    List.of(100L * (stream + 1)), java.util.Optional.of(
                    new com.github.auties00.parley.rtp.extension.VideoLayersAllocation.Resolution(width, height, 30)));
        }

        @Test
        @DisplayName("refuses to reuse a local SSRC and to send after close")
        void misuse() throws Exception {
            var pair = new Pair();
            var stream = pair.left.createSendStream(video().rtx(RTX_SSRC, 97).build());
            assertThrows(IllegalArgumentException.class,
                    () -> pair.left.createSendStream(SendStreamConfig.builder("x", RTX_SSRC, 96, 90_000).build()));
            send(stream, List.of(payload(1)), 0, true, Map.of(), VIDEO);
            pair.left.close();
            assertThrows(IllegalStateException.class,
                    () -> send(stream, List.of(payload(1)), 0, true, Map.of(), VIDEO));
            assertFalse(pair.net.left.sentRtcpOf(Bye.class).isEmpty());
        }
    }

    @Nested
    @DisplayName("NACK and retransmission")
    class Retransmission {
        @ParameterizedTest
        @ValueSource(booleans = {true, false})
        @DisplayName("recovers lost packets through NACK and RTX, or plain resends without RTX")
        void nackLoop(boolean rtx) throws Exception {
            var pair = new Pair();
            var config = video().feedback(Set.of(FeedbackMechanism.NACK, FeedbackMechanism.PLI));
            var receiver = videoReceiver().feedback(Set.of(FeedbackMechanism.NACK, FeedbackMechanism.PLI));
            if (rtx) {
                config.rtx(RTX_SSRC, 97);
                receiver.rtxPayloadType(97, 96);
            }
            var stream = pair.left.createSendStream(config.build());
            var rx = pair.receive(receiver.build());
            var dropped = new HashSet<Integer>();
            pair.net.left.dropRtp = packet -> packet.ssrc() == VIDEO_SSRC && (valueOf(packet) == 5
                    || valueOf(packet) == 6) && dropped.add(valueOf(packet));
            for (var i = 0; i < 20; i++) {
                send(stream, List.of(payload(i)), 3000L * i, true, Map.of(), VIDEO);
                pair.net.deliver();
            }
            assertEquals(new TreeSet<>(java.util.stream.IntStream.range(0, 20).boxed().toList()),
                    new TreeSet<>(values(pair.received)));
            assertEquals(List.of(0, 1, 2, 3, 4, 7, 5, 6), values(pair.received).subList(0, 8));
            assertEquals(1, pair.net.right.sentRtcpOf(Nack.class).size());
            var sendStatistics = stream.statistics();
            assertEquals(2, sendStatistics.retransmittedPacketsSent());
            assertEquals(1, sendStatistics.nackCount());
            var receiveStatistics = rx.statistics();
            assertEquals(2, receiveStatistics.retransmittedPacketsReceived());
            assertEquals(1, receiveStatistics.nackCount());
            assertEquals(rtx, receiveStatistics.rtxSsrc().isPresent());
            if (rtx) {
                assertTrue(pair.net.left.sentRtp.stream().anyMatch(packet -> packet.ssrc() == RTX_SSRC
                        && packet.extension(4).isPresent()));
            } else {
                // A resend under the original SRTP index must repeat the original bytes, send-time stamps included
                var copies = pair.net.left.sentRtp.stream().filter(packet -> valueOf(packet) == 5)
                        .map(packet -> packet.buffer().duplicate()).toList();
                assertEquals(2, copies.size());
                assertEquals(copies.get(0), copies.get(1));
            }
        }

        @Test
        @DisplayName("spends no retransmission budget on a resend the transport refused to protect")
        void refusedResendRefunded() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.left, 10).extensions(EXTENSIONS).build();
            var stream = session.createSendStream(video().feedback(Set.of(FeedbackMechanism.NACK)).build());
            var sequences = new ArrayList<Integer>();
            for (var i = 0; i < 10; i++) {
                send(stream, List.of(ByteBuffer.allocate(1000)), 3000L * i, true, Map.of(), VIDEO);
                sequences.add(net.left.sentRtp.getLast().sequence());
            }
            // the transport refuses every resend, as SRTP refuses an index older than its send window
            net.left.refuseRtp = _ -> true;
            RtpSessionMembershipTest.injectRtcp(net, new Nack(20, VIDEO_SSRC, sequences));
            net.left.refuseRtp = _ -> false;
            net.left.sentRtp.clear();
            net.clock.advanceMillis(10);
            RtpSessionMembershipTest.injectRtcp(net, new Nack(20, VIDEO_SSRC, sequences));
            assertEquals(sequences, net.left.sentRtp.stream().map(RtpPacket::sequence).toList());
            assertEquals(0, stream.retransmissionsDeclined());
        }

        @Test
        @DisplayName("resends no more bytes over a second than the media it sent, however often the peer NACKs")
        void nackBudget() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.left, 10).extensions(EXTENSIONS).build();
            var stream = session.createSendStream(video().rtx(RTX_SSRC, 97)
                    .feedback(Set.of(FeedbackMechanism.NACK)).build());
            var sequences = new ArrayList<Integer>();
            for (var i = 0; i < 200; i++) {
                send(stream, List.of(ByteBuffer.allocate(1000)), 3000L * i, true, Map.of(), VIDEO);
                sequences.add(net.left.sentRtp.getLast().sequence());
            }
            net.left.sentRtp.clear();
            // A hostile peer repeats a NACK of every packet in the history every 10 ms for a second
            for (var round = 0; round < 100; round++) {
                RtpSessionMembershipTest.injectRtcp(net, new Nack(20, VIDEO_SSRC, sequences));
                net.clock.advanceMillis(10);
            }
            // Every packet has the same size, so the budget of the media sent allows one resend of each
            var resent = net.left.sentRtp.stream().filter(packet -> packet.ssrc() == RTX_SSRC).count();
            assertTrue(resent <= sequences.size(), resent + " resends of " + sequences.size() + " packets");
            assertTrue(resent >= 150, "the first NACK is served: " + resent);
            assertTrue(stream.retransmissionsDeclined() > 0);
        }

        @Test
        @DisplayName("serves a late NACK of a key frame a quiet stream sent, while the history still holds it")
        void lateNackOfQuietStream() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.left, 10).extensions(EXTENSIONS).build();
            var stream = session.createSendStream(video().rtx(RTX_SSRC, 97)
                    .feedback(Set.of(FeedbackMechanism.NACK)).retransmission(RetransmissionPolicy.DEFAULT.withHistoryLength(Duration.ofSeconds(3))).build());
            // A 120-packet key frame, then 1.5 s of silence, as a static screen share sends
            var sequences = new ArrayList<Integer>();
            for (var i = 0; i < 120; i++) {
                send(stream, List.of(ByteBuffer.allocate(1000)), 0, i == 119, Map.of(), VIDEO);
                sequences.add(net.left.sentRtp.getLast().sequence());
            }
            net.left.sentRtp.clear();
            net.clock.advanceMillis(1_500);
            RtpSessionMembershipTest.injectRtcp(net, new Nack(20, VIDEO_SSRC, sequences));
            var resent = net.left.sentRtp.stream().filter(packet -> packet.ssrc() == RTX_SSRC).count();
            assertEquals(sequences.size(), resent, "declined: " + stream.retransmissionsDeclined());
            assertEquals(0, stream.retransmissionsDeclined());
        }

        @Test
        @DisplayName("serves a NACK of a packet near the end of a one-second history")
        void nackAtHistoryEdge() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.left, 10).extensions(EXTENSIONS).build();
            var stream = session.createSendStream(video().rtx(RTX_SSRC, 97)
                    .feedback(Set.of(FeedbackMechanism.NACK)).build());
            // Sent at the end of a tenth of a second, so the packet's bytes and the packet age out together
            net.clock.advanceMillis(99);
            send(stream, List.of(ByteBuffer.allocate(1000)), 0, true, Map.of(), VIDEO);
            var sequence = net.left.sentRtp.getLast().sequence();
            net.left.sentRtp.clear();
            net.clock.advanceMillis(950);
            RtpSessionMembershipTest.injectRtcp(net, new Nack(20, VIDEO_SSRC, List.of(sequence)));
            assertEquals(1, net.left.sentRtp.stream().filter(packet -> packet.ssrc() == RTX_SSRC).count());
        }

        @Test
        @DisplayName("retries NACKs after each round trip and gives the packet up without a PLI when retries run out")
        void retriesThenGiveUp() throws Exception {
            var pair = new Pair();
            var requests = new ArrayList<KeyFrameRequest>();
            var stream = pair.left.createSendStream(video().rtx(RTX_SSRC, 97)
                    .feedback(Set.of(FeedbackMechanism.NACK, FeedbackMechanism.PLI))
                    .keyFrameRequestListener(requests::add).build());
            pair.receive(videoReceiver().rtxPayloadType(97, 96).nackPolicy(NackPolicy.DEFAULT.withMaxRetries(3))
                    .feedback(Set.of(FeedbackMechanism.NACK, FeedbackMechanism.PLI)).build());
            pair.net.left.dropRtp = packet -> packet.ssrc() == RTX_SSRC || valueOf(packet) == 1;
            for (var i = 0; i < 3; i++) {
                send(stream, List.of(payload(i)), 3000L * i, true, Map.of(), VIDEO);
                pair.net.deliver();
            }
            assertEquals(1, pair.net.right.sentRtcpOf(Nack.class).size());
            for (var round = 0; round < 3; round++) {
                pair.net.clock.advanceMillis(150);
                pair.right.tick();
                pair.net.deliver();
            }
            assertEquals(3, pair.net.right.sentRtcpOf(Nack.class).size());
            assertEquals(0, pair.net.right.sentRtcpOf(PictureLossIndication.class).size());
            assertTrue(requests.isEmpty());
        }

        @Test
        @DisplayName("stops NACKing the packets before a key frame the receiver assembled, and asks for no second key frame")
        void keyFrameClearsNacks() throws Exception {
            var pair = new Pair();
            var requests = new ArrayList<KeyFrameRequest>();
            var stream = pair.left.createSendStream(video().rtx(RTX_SSRC, 97)
                    .feedback(Set.of(FeedbackMechanism.NACK, FeedbackMechanism.PLI))
                    .keyFrameRequestListener(requests::add).build());
            var rx = pair.receive(videoReceiver().rtxPayloadType(97, 96).nackPolicy(NackPolicy.DEFAULT.withMaxRetries(3))
                    .feedback(Set.of(FeedbackMechanism.NACK, FeedbackMechanism.PLI)).build());
            pair.net.left.dropRtp = packet -> packet.ssrc() == RTX_SSRC || valueOf(packet) == 1;
            for (var i = 0; i < 3; i++) {
                send(stream, List.of(payload(i)), 3000L * i, true, Map.of(), VIDEO);
                pair.net.deliver();
            }
            assertEquals(1, pair.net.right.sentRtcpOf(Nack.class).size());
            // Packet 2 starts a key frame the receiver's assembler then reports: packet 1 is of no use any more
            var keyFrame = pair.net.left.sentRtp.stream().filter(packet -> packet.ssrc() == VIDEO_SSRC
                    && valueOf(packet) == 2).findFirst().orElseThrow().sequence();
            rx.keyFrameReceived(keyFrame);
            for (var round = 0; round < 5; round++) {
                pair.net.clock.advanceMillis(150);
                pair.right.tick();
                pair.net.deliver();
            }
            assertEquals(1, pair.net.right.sentRtcpOf(Nack.class).size(), "no NACK after the key frame");
            assertEquals(0, pair.net.right.sentRtcpOf(PictureLossIndication.class).size(), "no second key frame");
            assertTrue(requests.isEmpty());
            assertThrows(IllegalArgumentException.class, () -> rx.keyFrameReceived(0x10000));
        }

        @Test
        @DisplayName("queues feedback for the next regular report when early feedback is not allowed")
        void compoundFeedback() throws Exception {
            var pair = new Pair(RtcpConfig.rfc3550(2_000_000));
            var stream = pair.left.createSendStream(video().feedback(Set.of(FeedbackMechanism.NACK)).build());
            pair.receive(videoReceiver().feedback(Set.of(FeedbackMechanism.NACK)).build());
            pair.net.left.dropRtp = packet -> valueOf(packet) == 1;
            for (var i = 0; i < 3; i++) {
                send(stream, List.of(payload(i)), 3000L * i, true, Map.of(), VIDEO);
                pair.net.deliver();
            }
            assertTrue(pair.net.right.sentRtcpOf(Nack.class).isEmpty());
            pair.net.clock.advanceMillis(10_000);
            pair.right.tick();
            var compound = pair.net.right.sentRtcp.getLast();
            assertTrue(compound.getFirst() instanceof ReceiverReport);
            assertTrue(compound.stream().anyMatch(packet -> packet instanceof SourceDescription));
            assertTrue(compound.stream().anyMatch(packet -> packet instanceof Nack));
        }

        @Test
        @DisplayName("drops duplicates and keeps sequence order with a reorder delay")
        void reorder() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.right, 20).extensions(EXTENSIONS).build();
            var stream = session.createReceiveStream(videoReceiver().reorderDelay(Duration.ofMillis(100)).build());
            var received = new ArrayList<Integer>();
            stream.setPacketReceiver(packet -> received.add(packet.sequence()));
            for (var sequence : List.of(10, 12, 11, 11, 13, 15)) {
                net.right.rtpReceiver.receive(raw(sequence), net.clock.nanos());
            }
            assertEquals(List.of(10, 11, 12, 13), received);
            net.clock.advanceMillis(100);
            session.tick();
            assertEquals(List.of(10, 11, 12, 13, 15), received);
            assertEquals(1, stream.statistics().packetsDuplicated());
        }

        @Test
        @DisplayName("hands packets the timer released over before a later packet the reader routed meanwhile")
        void timerReleaseOrder() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.right, 20).extensions(EXTENSIONS).build();
            var leaving = session.createSendStream(SendStreamConfig.builder("x", 4242, 96, 90_000).build());
            var stream = session.createReceiveStream(videoReceiver().reorderDelay(Duration.ofMillis(100)).build());
            var received = java.util.Collections.synchronizedList(new ArrayList<Integer>());
            stream.setPacketReceiver(packet -> received.add(packet.sequence()));
            // More than 50 members, so the BYE waits for the timer, which sends it between releasing the held
            // packets and delivering them
            for (var ssrc = 1; ssrc <= 60; ssrc++) {
                net.right.rtpReceiver.receive(RtpPacketWriter.into(ByteBuffer.allocate(64)).ssrc(70_000 + ssrc)
                        .payloadType(100).sequence(ssrc).timestamp(ssrc).payload(ByteBuffer.wrap(new byte[]{1}))
                        .finish(), net.clock.nanos());
            }
            for (var sequence : List.of(10, 12, 13)) {
                net.right.rtpReceiver.receive(raw(sequence), net.clock.nanos());
            }
            assertEquals(List.of(10), received);
            session.removeSendStream(leaving);
            assertEquals(1, session.pendingByeCount());
            net.clock.advanceMillis(10_000);
            var reader = new Thread[1];
            net.right.beforeRtcp = () -> {
                net.right.beforeRtcp = () -> {
                };
                reader[0] = Thread.ofPlatform().start(() -> net.right.rtpReceiver.receive(raw(14),
                        net.clock.nanos()));
                try {
                    reader[0].join(500);
                } catch (InterruptedException exception) {
                    throw new AssertionError(exception);
                }
            };
            session.tick();
            assertEquals(0, session.pendingByeCount());
            reader[0].join(5_000);
            assertFalse(reader[0].isAlive());
            assertEquals(List.of(10, 12, 13, 14), received);
        }

        @Test
        @DisplayName("wakes its timer once per new loss, not once per packet while losses are outstanding")
        void timerWakeUpsUnderLoss() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.right, 20).extensions(EXTENSIONS).build();
            session.createReceiveStream(videoReceiver().feedback(Set.of(FeedbackMechanism.NACK)).build());
            session.tick();
            var losses = 0;
            for (var sequence = 0; sequence < 400; sequence++) {
                net.clock.advanceMillis(1);
                if (sequence % 20 == 10) {
                    losses++;
                    continue;
                }
                net.right.rtpReceiver.receive(raw(sequence), net.clock.nanos());
                if (sequence % 20 == 19) {
                    session.tick();
                }
            }
            assertTrue(session.timerWakeUps() <= 2L * losses, session.timerWakeUps() + " wake-ups for " + losses
                    + " losses in 400 packets");
            assertFalse(net.right.sentRtcpOf(Nack.class).isEmpty());
        }

        @Test
        @DisplayName("delivers a packet from before the wrap that arrives after the first one as reordered")
        void lateBeforeFirstWrap() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.right, 20).extensions(EXTENSIONS).build();
            var stream = session.createReceiveStream(videoReceiver().reorderDelay(Duration.ofMillis(100))
                    .feedback(Set.of(FeedbackMechanism.NACK, FeedbackMechanism.PLI)).build());
            var received = new ArrayList<Integer>();
            stream.setPacketReceiver(packet -> received.add(packet.sequence()));
            for (var sequence : List.of(1, 65_534, 2, 3)) {
                net.right.rtpReceiver.receive(raw(sequence), net.clock.nanos());
            }
            assertEquals(List.of(1, 65_534, 2, 3), received, "a held packet waited for the reorder delay");
            net.clock.advanceMillis(1000);
            session.tick();
            assertTrue(net.right.sentRtcpOf(PictureLossIndication.class).isEmpty(), "a spurious key frame request");
            var nacked = new ArrayList<Integer>();
            for (var nack : net.right.sentRtcpOf(Nack.class)) {
                nacked.addAll(nack.sequences());
            }
            assertEquals(List.of(65_535, 0), nacked.stream().distinct().toList(),
                    "NACKs only the numbers between the late packet and the first one");
        }
    }

    static ByteBuffer raw(int sequence) {
        return RtpPacketWriter.into(ByteBuffer.allocate(64)).ssrc(VIDEO_SSRC).payloadType(96).sequence(sequence)
                .timestamp(3000L * sequence).extension(1, new Mid("v").encode())
                .payload(ByteBuffer.wrap(new byte[]{1})).finish();
    }

    @Nested
    @DisplayName("redundancy and FEC")
    class Redundancy {
        @Test
        @DisplayName("recovers a lost audio packet from the RED redundancy of the next one")
        void red() throws Exception {
            var pair = new Pair();
            var stream = pair.left.createSendStream(SendStreamConfig.builder("v", 7, 111, 48_000)
                    .extensions(EXTENSIONS).red(new RedConfig(63, 2)).build());
            var rx = pair.receive(ReceiveStreamConfig.builder(111, 48_000).mid("v").redPayloadType(63)
                    .extensions(EXTENSIONS).build());
            var count = new int[1];
            pair.net.left.dropRtp = packet -> ++count[0] == 4;
            for (var i = 0; i < 8; i++) {
                send(stream, List.of(payload(i)), 960L * i, false, Map.of(), AUDIO);
                pair.net.deliver();
            }
            assertEquals(List.of(0, 1, 2, 3, 4, 5, 6, 7), values(pair.received));
            assertTrue(pair.received.stream().allMatch(packet -> packet.payloadType() == 111));
            assertEquals(960L * 3, pair.received.get(3).timestamp());
            assertEquals(1, rx.statistics().packetsRecovered());
        }

        @Test
        @DisplayName("writes the RED payload of frames with a payload header byte for byte as the RED encoder does")
        void redWithPayloadHeader() throws Exception {
            var pair = new Pair();
            var stream = pair.left.createSendStream(SendStreamConfig.builder("v", 7, 111, 48_000)
                    .extensions(EXTENSIONS).red(new RedConfig(63, 2)).build());
            var reference = new com.github.auties00.parley.rtp.fec.RedEncoder(2, 1300);
            for (var i = 0; i < 5; i++) {
                var header = ByteBuffer.wrap(new byte[]{(byte) (0xA0 + i), (byte) i});
                var body = patterned(i, 20 + i);
                stream.send(List.of(new PacketizedPayload(header.duplicate(), body.duplicate(), true, Map.of())),
                        960L * i, AUDIO);
                var frame = ByteBuffer.allocate(header.remaining() + body.remaining()).put(header).put(body).flip();
                var expected = reference.encode(111, 960L * i, frame);
                var sent = pair.net.left.sentRtp.getLast();
                assertEquals(63, sent.payloadType());
                assertEquals(expected, sent.payload(), "frame " + i);
                var blocks = com.github.auties00.parley.rtp.fec.Red.decode(sent.payload(), sent.timestamp());
                assertEquals(Math.min(i, 2) + 1, blocks.size());
                assertEquals(frame, blocks.getLast().data());
            }
        }

        @Test
        @DisplayName("sends large consecutive frames without the redundancy that would take a packet past the budget")
        void redWithinBudget() throws Exception {
            var pair = new Pair();
            var stream = pair.left.createSendStream(SendStreamConfig.builder("v", 7, 111, 48_000)
                    .extensions(EXTENSIONS).red(new RedConfig(63, 1)).build());
            pair.receive(ReceiveStreamConfig.builder(111, 48_000).mid("v").redPayloadType(63)
                    .extensions(EXTENSIONS).build());
            int[] sizes = {1020, 1020, 600, 600, 1276, 100, 100};
            // Only the second 600-byte frame and the second 100-byte one have room for their predecessor (a
            // 1276-byte frame is past the RED block length anyway)
            int[] blockCounts = {1, 1, 1, 2, 1, 1, 2};
            for (var i = 0; i < sizes.length; i++) {
                stream.send(List.of(PacketizedPayload.of(patterned(i, sizes[i]), true)), 960L * i, AUDIO);
                pair.net.deliver();
                var sent = pair.net.left.sentRtp.getLast();
                assertTrue(sent.payload().remaining() <= com.github.auties00.parley.payload.PacketizerConfig
                        .AUDIO_PAYLOAD_SIZE, "frame " + i + ": " + sent.payload().remaining());
                var blocks = com.github.auties00.parley.rtp.fec.Red.decode(sent.payload(), sent.timestamp());
                assertEquals(blockCounts[i], blocks.size(), "frame " + i);
                assertEquals(patterned(i, sizes[i]), blocks.getLast().data(), "frame " + i);
            }
            assertEquals(List.of(0, 1, 2, 3, 4, 5, 6), values(pair.received));
        }

        @Test
        @DisplayName("places a RED block by its timestamp when the sender left out a previous encoding")
        void redSkippedEncoding() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.right, 20).extensions(EXTENSIONS).build();
            var rx = session.createReceiveStream(ReceiveStreamConfig.builder(111, 48_000).ssrc(7).redPayloadType(63)
                    .extensions(EXTENSIONS).build());
            var received = new ArrayList<int[]>();
            rx.setPacketReceiver(packet -> received.add(new int[]{packet.sequence(), valueOf(packet),
                    (int) packet.timestamp()}));
            // 12 and 13 are lost; 14 carries 12 as its only redundant block, because 13 did not fit
            for (var sequence : List.of(10, 11)) {
                net.right.rtpReceiver.receive(red(sequence, List.of()), net.clock.nanos());
            }
            net.right.rtpReceiver.receive(red(14, List.of(12)), net.clock.nanos());
            net.right.rtpReceiver.receive(red(13, List.of()), net.clock.nanos());
            for (var entry : received) {
                assertEquals(entry[0], entry[1], "sequence " + entry[0] + " carries the frame of " + entry[1]);
                assertEquals(960 * entry[0], entry[2]);
            }
            assertEquals(Set.of(10, 11, 12, 13, 14), received.stream().map(entry -> entry[0])
                    .collect(java.util.stream.Collectors.toSet()));
            assertEquals(0, rx.statistics().packetsDuplicated());
        }

        @Test
        @DisplayName("holds the primary it rebuilds from a RED packet for reordering without copying it again")
        void redHeldPrimaryNotCopied() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.right, 20).extensions(EXTENSIONS).build();
            var rx = session.createReceiveStream(ReceiveStreamConfig.builder(111, 48_000).ssrc(7).redPayloadType(63)
                    .reorderDelay(Duration.ofSeconds(10)).extensions(EXTENSIONS).build());
            var delivered = new int[1];
            rx.setPacketReceiver(packet -> delivered[0]++);
            var primary = new byte[8_000];
            var wire = ByteBuffer.allocate(8_100);
            var threads = (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();
            var measured = 0L;
            var rounds = 400;
            for (var round = 0; round < rounds; round++) {
                // 4k + 2 is late: 4k + 3 is held until it arrives, then both are delivered
                var base = 4 * round;
                for (var offset : new int[]{0, 1, 3, 2}) {
                    var sequence = base + offset;
                    var body = com.github.auties00.parley.rtp.fec.Red.encode(List.of(), 111,
                            ByteBuffer.wrap(primary));
                    var packet = RtpPacketWriter.into(wire.clear()).ssrc(7).payloadType(63).sequence(sequence)
                            .timestamp(960L * sequence).payload(body).finish();
                    var before = threads.getCurrentThreadAllocatedBytes();
                    net.right.rtpReceiver.receive(packet, net.clock.nanos());
                    if (offset == 3 && round >= rounds / 2) {
                        measured += threads.getCurrentThreadAllocatedBytes() - before;
                    }
                }
            }
            assertEquals(4 * rounds, delivered[0]);
            var perPacket = measured / (rounds / 2);
            // The rebuilt primary is one 8,000-byte copy; holding it copied it a second time
            assertTrue(perPacket < 12_000, "a held RED packet allocated " + perPacket + " bytes");
        }

        /// A RED packet of the audio frame numbered `sequence`, repeating the frames numbered `redundant`.
        static ByteBuffer red(int sequence, List<Integer> redundant) {
            var blocks = new ArrayList<com.github.auties00.parley.rtp.fec.Red.Redundant>();
            for (var frame : redundant) {
                blocks.add(new com.github.auties00.parley.rtp.fec.Red.Redundant(111, 960 * (sequence - frame),
                        payload(frame)));
            }
            var body = com.github.auties00.parley.rtp.fec.Red.encode(blocks, 111, payload(sequence));
            return RtpPacketWriter.into(ByteBuffer.allocate(128)).ssrc(7).payloadType(63).sequence(sequence)
                    .timestamp(960L * sequence).payload(body).finish();
        }

        @Test
        @DisplayName("recovers lost video packets from ULPFEC carried in RED")
        void ulpfec() throws Exception {
            var pair = new Pair();
            var stream = pair.left.createSendStream(video().fec(new FecConfig.Ulpfec(100, 101, 50)).build());
            var rx = pair.receive(videoReceiver().fec(new FecConfig.Ulpfec(100, 101, 0)).build());
            pair.net.left.dropRtp = packet -> {
                var blocks = packet.payloadType() == 100 && packet.payload().get(0) == 96;
                return blocks && packet.payload().get(1) == 2;
            };
            for (var frame = 0; frame < 3; frame++) {
                var payloads = new ArrayList<ByteBuffer>();
                for (var i = 0; i < 4; i++) {
                    payloads.add(payload(frame * 4 + i).position(0));
                }
                send(stream, payloads, 3000L * frame, true, Map.of(), VIDEO);
                pair.net.deliver();
            }
            var values = new TreeSet<>(values(pair.received));
            assertEquals(12, values.size());
            assertTrue(rx.statistics().packetsRecovered() >= 1);
            assertTrue(rx.statistics().fecPacketsReceived() >= 3);
            assertEquals(6, stream.statistics().fecPacketsSent());
            assertTrue(pair.received.stream().allMatch(packet -> packet.payloadType() == 96));
        }

        @Test
        @DisplayName("counts the FEC packets no recovery used, a count that never decreases")
        void fecPacketsDiscarded() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.right, 20).extensions(EXTENSIONS).build();
            var rx = session.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).ssrc(7)
                    .fec(new FecConfig.Flexfec(98, 3333, false, 0)).build());
            var delivered = new ArrayList<Integer>();
            rx.setPacketReceiver(packet -> delivered.add(packet.sequence()));
            var media = new ArrayList<ByteBuffer>();
            for (var sequence = 0; sequence < 7; sequence++) {
                media.add(RtpPacketWriter.into(ByteBuffer.allocate(64)).ssrc(7).payloadType(96).sequence(sequence)
                        .timestamp(3000L * sequence).payload(payload(sequence)).finish());
            }
            var fecSequence = new int[1];
            java.util.function.Function<List<ByteBuffer>, ByteBuffer> fec = protectedPackets -> {
                var encoder = new com.github.auties00.parley.rtp.fec.FecEncoder(
                        com.github.auties00.parley.rtp.fec.FecFormat.FLEXFEC, 7, 30);
                protectedPackets.forEach(packet -> encoder.add(packet.duplicate()));
                var payloads = encoder.flush();
                assertEquals(1, payloads.size());
                return RtpPacketWriter.into(ByteBuffer.allocate(256)).ssrc(3333).payloadType(98)
                        .sequence(fecSequence[0]++).timestamp(0).csrcs(List.of(7L)).payload(payloads.getFirst())
                        .finish();
            };
            var counts = new ArrayList<Long>();
            net.right.rtpReceiver.receive(media.get(0).duplicate(), net.clock.nanos());
            // The FEC packet protects 0..2 while 1 and 2 are missing: it waits, so nothing is discarded yet
            net.right.rtpReceiver.receive(fec.apply(media.subList(0, 3)), net.clock.nanos());
            counts.add(rx.statistics().fecPacketsDiscarded());
            // 1 arrives and the waiting payload rebuilds 2: the payload was used
            net.right.rtpReceiver.receive(media.get(1).duplicate(), net.clock.nanos());
            counts.add(rx.statistics().fecPacketsDiscarded());
            assertEquals(1, rx.statistics().packetsRecovered());
            // Every packet 3..5 protects arrived: the FEC packet repairs nothing
            for (var sequence = 3; sequence < 6; sequence++) {
                net.right.rtpReceiver.receive(media.get(sequence).duplicate(), net.clock.nanos());
            }
            net.right.rtpReceiver.receive(fec.apply(media.subList(3, 6)), net.clock.nanos());
            counts.add(rx.statistics().fecPacketsDiscarded());
            assertEquals(List.of(0L, 0L, 1L), counts);
            assertEquals(2, rx.statistics().fecPacketsReceived());
            assertEquals(Set.of(0, 1, 2, 3, 4, 5), Set.copyOf(delivered));
        }

        @ParameterizedTest
        @ValueSource(strings = {"other", "several", "none"})
        @DisplayName("recovers nothing from RFC 8627 parity whose CSRC list is not exactly the protected SSRC")
        void flexfecCsrcs(String csrcs) throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.right, 20).extensions(EXTENSIONS).build();
            var rx = session.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).ssrc(7)
                    .fec(new FecConfig.Flexfec(98, 3333, false, 0)).build());
            var delivered = new ArrayList<RtpPacket>();
            rx.setPacketReceiver(packet -> delivered.add(packet.copy()));
            var own = new ArrayList<ByteBuffer>();
            var other = new ArrayList<ByteBuffer>();
            for (var sequence = 0; sequence < 3; sequence++) {
                own.add(RtpPacketWriter.into(ByteBuffer.allocate(64)).ssrc(7).payloadType(96).sequence(sequence)
                        .timestamp(3000L * sequence).payload(payload(sequence)).finish());
                other.add(RtpPacketWriter.into(ByteBuffer.allocate(64)).ssrc(9).payloadType(96).sequence(sequence)
                        .timestamp(3000L * sequence).payload(payload(40 + sequence)).finish());
            }
            ByteBuffer parity;
            List<Long> list;
            switch (csrcs) {
                case "other" -> {
                    // A repair stream of source 9 sharing the repair SSRC: its parity is XORed with source 9's packets
                    var encoder = new com.github.auties00.parley.rtp.fec.FecEncoder(
                            com.github.auties00.parley.rtp.fec.FecFormat.FLEXFEC, 9, 30);
                    other.forEach(packet -> encoder.add(packet.duplicate()));
                    parity = encoder.flush().getFirst();
                    list = List.of(9L);
                }
                case "several" -> {
                    // Protects 0..2 of source 7 and 0 of source 9: a second SN base and mask follow the first
                    var encoder = new com.github.auties00.parley.rtp.fec.FecEncoder(
                            com.github.auties00.parley.rtp.fec.FecFormat.FLEXFEC, 7, 30);
                    own.forEach(packet -> encoder.add(packet.duplicate()));
                    var single = encoder.flush().getFirst();
                    var bytes = new byte[single.remaining() + 4];
                    single.get(single.position(), bytes, 0, 12);
                    bytes[12] = 0;
                    bytes[13] = 0;
                    bytes[14] = 0x40;
                    bytes[15] = 0;
                    single.get(single.position() + 12, bytes, 16, single.remaining() - 12);
                    parity = ByteBuffer.wrap(bytes);
                    list = List.of(7L, 9L);
                }
                default -> {
                    var encoder = new com.github.auties00.parley.rtp.fec.FecEncoder(
                            com.github.auties00.parley.rtp.fec.FecFormat.FLEXFEC, 7, 30);
                    own.forEach(packet -> encoder.add(packet.duplicate()));
                    parity = encoder.flush().getFirst();
                    list = List.of();
                }
            }
            net.right.rtpReceiver.receive(own.get(0).duplicate(), net.clock.nanos());
            net.right.rtpReceiver.receive(own.get(2).duplicate(), net.clock.nanos());
            net.right.rtpReceiver.receive(RtpPacketWriter.into(ByteBuffer.allocate(256)).ssrc(3333).payloadType(98)
                    .sequence(0).timestamp(0).csrcs(list).payload(parity).finish(), net.clock.nanos());
            for (var packet : delivered) {
                assertEquals(own.get(packet.sequence()), packet.buffer(), "packet " + packet.sequence());
            }
            assertEquals(List.of(0, 2), delivered.stream().map(RtpPacket::sequence).toList());
            assertEquals(0, rx.statistics().packetsRecovered());
            assertEquals(1, rx.statistics().fecPacketsReceived());
            assertEquals(1, rx.statistics().fecPacketsDiscarded());
        }

        @Test
        @DisplayName("reports the sequence number of every ULPFEC packet in RED to the empty packet receiver, and every other one as media")
        void ulpfecEmptyPackets() throws Exception {
            var pair = new Pair();
            var stream = pair.left.createSendStream(video().fec(new FecConfig.Ulpfec(100, 101, 50)).build());
            var rx = pair.receive(videoReceiver().fec(new FecConfig.Ulpfec(100, 101, 0)).build());
            var media = new TreeSet<Integer>();
            var empty = new TreeSet<Integer>();
            rx.setPacketReceiver(packet -> assertTrue(media.add(packet.sequence())));
            rx.setEmptyPacketReceiver(sequence -> assertTrue(empty.add(sequence)));
            for (var frame = 0; frame < 3; frame++) {
                var payloads = new ArrayList<ByteBuffer>();
                for (var i = 0; i < 4; i++) {
                    payloads.add(payload(frame * 4 + i).position(0));
                }
                send(stream, payloads, 3000L * frame, true, Map.of(), VIDEO);
                pair.net.deliver();
            }
            assertEquals(12, media.size());
            assertEquals(stream.statistics().fecPacketsSent(), empty.size());
            assertTrue(java.util.Collections.disjoint(media, empty));
            var all = new TreeSet<>(media);
            all.addAll(empty);
            assertEquals(all.last() - all.first() + 1, all.size(), "the numbers left a gap: " + all);
        }

        @Test
        @DisplayName("reports a padding-only packet on the media SSRC as empty, before the media its arrival releases")
        void paddingEmptyPacket() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.right, 20).extensions(EXTENSIONS).build();
            var stream = session.createReceiveStream(videoReceiver().reorderDelay(Duration.ofMillis(100)).build());
            var events = new ArrayList<String>();
            stream.setPacketReceiver(packet -> events.add("media " + packet.sequence()));
            stream.setEmptyPacketReceiver(sequence -> events.add("empty " + sequence));
            net.right.rtpReceiver.receive(raw(10), net.clock.nanos());
            net.right.rtpReceiver.receive(raw(12), net.clock.nanos());
            var padding = RtpPacketWriter.into(ByteBuffer.allocate(128)).ssrc(VIDEO_SSRC).payloadType(96).sequence(11)
                    .timestamp(30_000L).extension(1, new Mid("v").encode()).payload(ByteBuffer.allocate(0))
                    .padding(64).finish();
            net.right.rtpReceiver.receive(padding, net.clock.nanos());
            assertEquals(List.of("media 10", "empty 11", "media 12"), events);
            assertEquals(0, stream.statistics().packetsLost());
        }

        @ParameterizedTest
        @ValueSource(booleans = {true, false})
        @DisplayName("hands receivers FEC-protected packets that own their bytes, so keeping one copies nothing")
        void fecDeliveriesOwned(boolean ulpfec) throws Exception {
            var pair = new Pair();
            FecConfig sent = ulpfec ? new FecConfig.Ulpfec(100, 101, 50) : new FecConfig.Flexfec(98, 3333, false, 50);
            FecConfig received = ulpfec ? new FecConfig.Ulpfec(100, 101, 0) : new FecConfig.Flexfec(98, 3333, false, 0);
            var stream = pair.left.createSendStream(video().fec(sent).build());
            var rx = pair.receive(videoReceiver().fec(received).build());
            var copies = new ArrayList<Boolean>();
            rx.setPacketReceiver(packet -> copies.add(packet.copy() == packet));
            for (var frame = 0; frame < 3; frame++) {
                var payloads = new ArrayList<ByteBuffer>();
                for (var i = 0; i < 4; i++) {
                    payloads.add(payload(frame * 4 + i));
                }
                send(stream, payloads, 3000L * frame, true, Map.of(), VIDEO);
                pair.net.deliver();
            }
            assertEquals(12, copies.size());
            assertTrue(copies.stream().allMatch(Boolean::booleanValue), "copied on keeping: " + copies);
        }

        @Test
        @DisplayName("copies a RED packet once on its way to a receiver that keeps it, with ULPFEC negotiated")
        void ulpfecReceiveCopiesOnce() {
            var net = new TestNetwork();
            var session = net.session(net.right, 20).extensions(EXTENSIONS).build();
            var rx = session.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).ssrc(7)
                    .fec(new FecConfig.Ulpfec(63, 64, 0)).extensions(EXTENSIONS).build());
            var kept = new long[1];
            rx.setPacketReceiver(packet -> kept[0] += packet.copy().length());
            var primary = new byte[8_000];
            var wire = ByteBuffer.allocate(8_100);
            var threads = (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();
            var measured = 0L;
            var rounds = 800;
            for (var sequence = 0; sequence < rounds; sequence++) {
                var body = com.github.auties00.parley.rtp.fec.Red.encode(List.of(), 96, ByteBuffer.wrap(primary));
                var packet = RtpPacketWriter.into(wire.clear()).ssrc(7).payloadType(63).sequence(sequence)
                        .timestamp(3000L * sequence).payload(body).finish();
                var before = threads.getCurrentThreadAllocatedBytes();
                net.right.rtpReceiver.receive(packet, net.clock.nanos());
                if (sequence >= rounds / 2) {
                    measured += threads.getCurrentThreadAllocatedBytes() - before;
                }
            }
            assertEquals(8_000L * rounds, kept[0] - 12L * rounds);
            var perPacket = measured / (rounds / 2);
            // The rebuilt primary is one 8,000-byte copy: the FEC decoder shares it and the receiver keeps it
            assertTrue(perPacket < 12_000, "a kept RED packet allocated " + perPacket + " bytes");
        }

        @Test
        @DisplayName("writes each repair packet around the payload the FEC encoder produced, without copying it")
        void repairWrittenInPlace() throws Exception {
            var plain = sendAllocation(null);
            var ulpfec = sendAllocation(new FecConfig.Ulpfec(100, 101, 50));
            var flexfec = sendAllocation(new FecConfig.Flexfec(98, 3333, false, 50));
            // Three repair packets of about 1,050 bytes a frame: protecting a frame allocates about 9,900 bytes
            // with each written once, and about 3,400 more with a second copy of each
            assertTrue(ulpfec - plain < 11_700, "ULPFEC " + ulpfec + " bytes per frame, none " + plain);
            assertTrue(flexfec - plain < 11_700, "FlexFEC " + flexfec + " bytes per frame, none " + plain);
        }

        @Test
        @DisplayName("writes each ULPFEC media packet once, allocating no more per frame than FlexFEC")
        void ulpfecWritesOnce() throws Exception {
            var ulpfec = sendAllocation(new FecConfig.Ulpfec(100, 101, 50));
            var flexfec = sendAllocation(new FecConfig.Flexfec(98, 3333, false, 50));
            // A second copy of the frame's five 1,000-byte packets, written only for the encoder, came on top
            assertTrue(ulpfec - flexfec < 1_500, "ULPFEC " + ulpfec + " bytes per frame, FlexFEC " + flexfec);
        }

        /// {@return the bytes sending one five-packet frame allocates, on average over the second half of the
        /// frames}
        ///
        /// @param fec the FEC to protect the frames with, or `null` for none
        private static long sendAllocation(FecConfig fec) throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.left, 10).extensions(EXTENSIONS).build();
            var config = video().feedback(Set.of(FeedbackMechanism.NACK));
            if (fec != null) {
                config.fec(fec);
            }
            var stream = session.createSendStream(config.build());
            var payloads = new ArrayList<ByteBuffer>();
            for (var i = 0; i < 5; i++) {
                payloads.add(ByteBuffer.allocate(1000));
            }
            var threads = (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();
            var frames = 2_000;
            var measured = 0L;
            for (var frame = 0; frame < frames; frame++) {
                net.left.sentRtp.clear();
                net.clock.advanceMillis(33);
                var before = threads.getCurrentThreadAllocatedBytes();
                send(stream, payloads, 3000L * frame, true, Map.of(), VIDEO);
                if (frame >= frames / 2) {
                    measured += threads.getCurrentThreadAllocatedBytes() - before;
                }
            }
            return measured / (frames / 2);
        }

        @ParameterizedTest
        @ValueSource(booleans = {true, false})
        @DisplayName("recovers lost video packets from FlexFEC on its own SSRC")
        void flexfec(boolean draft03) throws Exception {
            var pair = new Pair();
            var stream = pair.left.createSendStream(video().fec(new FecConfig.Flexfec(98, 3333, draft03, 50))
                    .build());
            var rx = pair.receive(videoReceiver().fec(new FecConfig.Flexfec(98, 3333, draft03, 0)).build());
            pair.net.left.dropRtp = packet -> packet.ssrc() == VIDEO_SSRC && valueOf(packet) % 4 == 1;
            for (var frame = 0; frame < 3; frame++) {
                var payloads = new ArrayList<ByteBuffer>();
                for (var i = 0; i < 4; i++) {
                    payloads.add(payload(frame * 4 + i));
                }
                send(stream, payloads, 3000L * frame, true, Map.of(), VIDEO);
                pair.net.deliver();
            }
            assertEquals(12, new TreeSet<>(values(pair.received)).size());
            assertEquals(3, rx.statistics().packetsRecovered());
            assertTrue(pair.net.left.sentRtp.stream().anyMatch(packet -> packet.ssrc() == 3333));
        }

        @Test
        @DisplayName("rebuilds no packet from an RTX retransmission, whose header differs from the original FlexFEC protects")
        void flexfecSkipsRetransmissions() throws Exception {
            var pair = new Pair();
            var stream = pair.left.createSendStream(video().rtx(RTX_SSRC, 97)
                    .fec(new FecConfig.Flexfec(98, 3333, false, 25)).feedback(Set.of(FeedbackMechanism.NACK)).build());
            var rx = pair.receive(videoReceiver().rtxPayloadType(97, 96).fec(new FecConfig.Flexfec(98, 3333, false, 0))
                    .feedback(Set.of(FeedbackMechanism.NACK)).build());
            send(stream, List.of(patterned(0, 40)), 0, true, Map.of(), VIDEO);
            pair.net.deliver();
            var first = pair.net.left.sentRtp.stream().filter(packet -> packet.ssrc() == VIDEO_SSRC).findFirst()
                    .orElseThrow();
            // Once the receiver reports on the media SSRC its packets carry no MID, while RTX keeps writing it, so a
            // restored packet is four bytes longer than the one the FlexFEC packet protects
            RtpSessionMembershipTest.injectRtcp(pair.net, new ReceiverReport(20,
                    List.of(new ReceptionReport(VIDEO_SSRC, 0, 0, first.sequence(), 0, 0, 0))));
            var dropped = new HashSet<Integer>();
            pair.net.left.dropRtp = packet -> packet.ssrc() == VIDEO_SSRC && (valueOf(packet) == 2
                    || valueOf(packet) == 3) && dropped.add(valueOf(packet));
            // The first packet is the longest, so the parity is long enough for the wrong length a restored packet yields
            send(stream, List.of(patterned(1, 80), patterned(2, 40), patterned(3, 40), patterned(4, 40)), 3000, true,
                    Map.of(), VIDEO);
            pair.net.deliver();
            for (var frame = 5; frame < 10; frame++) {
                send(stream, List.of(patterned(frame, 40)), 3000L * frame, true, Map.of(), VIDEO);
                pair.net.deliver();
            }
            assertEquals(Set.of(2, 3), dropped);
            assertTrue(pair.net.left.sentRtp.stream().anyMatch(packet -> packet.ssrc() == RTX_SSRC
                    && packet.extension(1).isPresent()), "no RTX packet with a MID");
            for (var packet : pair.received) {
                assertEquals(patterned(valueOf(packet), valueOf(packet) == 1 ? 80 : 40), packet.payload(),
                        "packet " + packet.sequence());
            }
            assertEquals(new TreeSet<>(java.util.stream.IntStream.range(0, 10).boxed().toList()),
                    new TreeSet<>(values(pair.received)));
            assertEquals(0, rx.statistics().packetsRecovered());
        }
    }

    @Nested
    @DisplayName("RTCP")
    class Rtcp {
        @Test
        @DisplayName("anchors the sender report on a frame's capture time and sends it in abs-capture-time")
        void captureTimeAnchorsSenderReport() throws Exception {
            var net = new TestNetwork();
            var extensions = HeaderExtensionMap.of(Map.of(1, HeaderExtensionUris.MID,
                    4, HeaderExtensionUris.TRANSPORT_WIDE_CC, 6, HeaderExtensionUris.ABS_CAPTURE_TIME));
            var session = net.session(net.left, 10).extensions(extensions).build();
            var stream = session.createSendStream(SendStreamConfig.builder("v", VIDEO_SSRC, 96, 90_000)
                    .extensions(extensions).build());
            // The encoder took 60 ms: the frame is written 60 ms after its capture
            var capture = net.clock.instant().minusMillis(60);
            stream.send(List.of(new PacketizedPayload(payload(1), false, Map.of()),
                    new PacketizedPayload(payload(2), true, Map.of())), 90_000, VIDEO,
                    RtpSendStream.FrameInfo.DELTA.withCaptureTime(capture));
            var first = net.left.sentRtp.getFirst();
            assertEquals(NtpTime.fromInstant(capture), first.extension(6).orElseThrow().getLong());
            assertTrue(net.left.sentRtp.get(1).extension(6).isEmpty(), "only a frame's first packet carries it");
            // A frame 1/30 s later, captured where the RTP clock puts it, needs no value of its own
            net.left.sentRtp.clear();
            var next = capture.plusNanos(33_333_333);
            stream.send(List.of(new PacketizedPayload(payload(3), true, Map.of())), 93_000, VIDEO,
                    RtpSendStream.FrameInfo.DELTA.withCaptureTime(next));
            assertTrue(net.left.sentRtp.getFirst().extension(6).isEmpty());
            // One captured 10 ms before where the RTP clock puts it carries its own
            net.left.sentRtp.clear();
            var late = capture.plusNanos(66_666_666 - 10_000_000);
            stream.send(List.of(new PacketizedPayload(payload(4), true, Map.of())), 96_000, VIDEO,
                    RtpSendStream.FrameInfo.DELTA.withCaptureTime(late));
            assertEquals(NtpTime.fromInstant(late), net.left.sentRtp.getFirst().extension(6).orElseThrow().getLong());
            net.clock.advanceMillis(1100);
            session.tick();
            var report = net.left.sentRtcpOf(SenderReport.class).getLast();
            var reportTime = NtpTime.toInstant(report.ntpTimestamp());
            // The report's NTP time and RTP timestamp name the same instant on the capture clock of the last frame
            var sinceCapture = Duration.between(late, reportTime).toNanos();
            assertEquals(96_000 + sinceCapture * 90 / 1_000_000, report.rtpTimestamp(), 1);
        }

        @Test
        @DisplayName("anchors the sender report on the send time of a frame without a capture time")
        void sendTimeAnchorsSenderReport() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.left, 10).extensions(EXTENSIONS).build();
            var stream = session.createSendStream(video().build());
            var sent = net.clock.instant();
            send(stream, List.of(payload(1)), 90_000, true, Map.of(), VIDEO);
            net.clock.advanceMillis(1100);
            session.tick();
            var report = net.left.sentRtcpOf(SenderReport.class).getLast();
            var sinceSend = Duration.between(sent, NtpTime.toInstant(report.ntpTimestamp())).toNanos();
            assertEquals(90_000 + sinceSend * 90 / 1_000_000, report.rtpTimestamp(), 1);
        }

        @Test
        @DisplayName("reports loss, measures the round trip from LSR and DLSR, and maps the sender clock")
        void reportsAndRtt() throws Exception {
            var pair = new Pair();
            var observer = new TestObserver();
            var left = pair.net.session(pair.net.left, 10).extensions(EXTENSIONS).feedbackObserver(observer).build();
            var stream = left.createSendStream(video().build());
            var rx = pair.receive(videoReceiver().build());
            var count = new int[1];
            pair.net.left.dropRtp = packet -> ++count[0] == 4 || count[0] == 8;
            for (var i = 0; i < 10; i++) {
                send(stream, List.of(payload(i)), 3000L * i, true, Map.of(), VIDEO);
            }
            pair.net.deliver();
            pair.net.clock.advanceMillis(1100);
            left.tick();
            assertTrue(pair.net.left.sentRtcp.getLast().getFirst() instanceof SenderReport);
            pair.net.clock.advanceMillis(50);
            var senderReportArrival = pair.net.clock.nanos();
            pair.net.deliver();
            var mapping = rx.senderClock().orElseThrow();
            assertEquals(3000L * 9 + 90_000L * 1100 / 1000, mapping.rtpTimestamp());
            pair.net.clock.advanceMillis(200);
            pair.right.tick();
            var compound = pair.net.right.sentRtcp.getLast();
            var report = (ReceiverReport) compound.getFirst();
            var block = report.reports().getFirst();
            assertEquals(VIDEO_SSRC, block.ssrc());
            assertEquals(2, block.cumulativeLost());
            assertEquals(2 * 256 / 10, block.fractionLost());
            assertTrue(compound.stream().anyMatch(packet -> packet instanceof ExtendedReport));
            pair.net.clock.advanceMillis(50);
            var receiverReportArrival = pair.net.clock.nanos();
            pair.net.deliver();
            pair.net.clock.advanceMillis(300);
            var remote = stream.statistics().remote().orElseThrow();
            assertEquals(receiverReportArrival, remote.receivedNanos(), "stamped with the arrival, not the read");
            assertEquals(senderReportArrival, rx.statistics().remoteSender().orElseThrow().receivedNanos());
            assertEquals(2, remote.packetsLost());
            assertEquals(100, remote.roundTripTime().orElseThrow().toMillis(), 1);
            assertEquals(1, observer.reports.size());
            assertEquals(100, observer.rtts.getFirst() / 1_000_000L, 1);
            assertEquals(observer.rtts, observer.roundTrips, "the measured round trip is reported to the observer");
            assertEquals(2, rx.statistics().packetsLost());
            assertEquals(1, rx.statistics().remoteSender().orElseThrow().reportsReceived());
            assertEquals(10, rx.statistics().remoteSender().orElseThrow().packetsSent());
            pair.net.clock.advanceMillis(2000);
            left.tick();
            assertTrue(pair.net.left.sentRtcp.getLast().stream().anyMatch(packet -> packet instanceof ExtendedReport
                    xr && xr.blocks().stream().anyMatch(b -> b instanceof ExtendedReport.Dlrr)));
            pair.net.clock.advanceMillis(50);
            pair.net.deliver();
            var receiverRtt = rx.statistics().roundTripTime().orElseThrow();
            assertTrue(Math.abs(receiverRtt.toMillis() - 100) <= 1, receiverRtt.toString());
            assertEquals(1, rx.statistics().roundTripTimeMeasurements());
            assertEquals(receiverRtt, rx.statistics().totalRoundTripTime());
            for (var round = 0; round < 20 && rx.statistics().roundTripTimeMeasurements() < 2; round++) {
                pair.net.clock.advanceMillis(1000);
                pair.right.tick();
                pair.net.clock.advanceMillis(50);
                pair.net.deliver();
                left.tick();
                pair.net.clock.advanceMillis(50);
                pair.net.deliver();
            }
            var after = rx.statistics();
            assertEquals(2, after.roundTripTimeMeasurements(), "every DLRR measurement is counted");
            assertEquals(receiverRtt.plus(after.roundTripTime().orElseThrow()), after.totalRoundTripTime(),
                    "the total is the sum of the measurements");
            assertEquals("left", pair.right.remoteCname(VIDEO_SSRC).orElseThrow());
        }

        @Test
        @DisplayName("reports the remote sender as it stood at the snapshot's moment, not a sender report that arrived after it")
        void remoteSenderAsOf() throws Exception {
            var pair = new Pair();
            var left = pair.net.session(pair.net.left, 10).extensions(EXTENSIONS).build();
            var stream = left.createSendStream(video().build());
            var rx = pair.receive(videoReceiver().build());
            send(stream, List.of(payload(0)), 0, true, Map.of(), VIDEO);
            pair.net.deliver();
            pair.net.clock.advanceMillis(1100);
            left.tick();
            pair.net.clock.advanceMillis(50);
            var first = pair.net.clock.nanos();
            pair.net.deliver();
            // a stream reports only while it sends, so every round sends a packet before the session may report
            for (var round = 1; round <= 20 && rx.statistics().remoteSender().orElseThrow().reportsReceived() < 2;
                 round++) {
                send(stream, List.of(payload(round)), 3000L * round, true, Map.of(), VIDEO);
                pair.net.deliver();
                pair.net.clock.advanceMillis(1000);
                left.tick();
                pair.net.clock.advanceMillis(50);
                pair.net.deliver();
            }
            var last = rx.statistics().remoteSender().orElseThrow();
            assertEquals(2, last.reportsReceived());
            assertTrue(last.packetsSent() > 1, "the second report counts the later packets");
            var before = rx.statistics(last.receivedNanos() - 1).remoteSender().orElseThrow();
            assertEquals(first, before.receivedNanos());
            assertEquals(1, before.reportsReceived());
            assertEquals(1, before.packetsSent());
            assertTrue(before.remoteTimestamp().isBefore(last.remoteTimestamp()));
            assertEquals(last, rx.statistics(last.receivedNanos()).remoteSender().orElseThrow());
            assertTrue(rx.statistics(first - 1).remoteSender().isEmpty(), "no report had arrived yet");
        }

        @Test
        @DisplayName("forwards key frame requests, deduplicating FIR retransmissions")
        void keyFrames() throws Exception {
            var pair = new Pair();
            var requests = new ArrayList<KeyFrameRequest>();
            var stream = pair.left.createSendStream(video().feedback(Set.of(FeedbackMechanism.FIR))
                    .keyFrameRequestListener(requests::add).build());
            var rx = pair.receive(videoReceiver().ssrc(VIDEO_SSRC).feedback(Set.of(FeedbackMechanism.FIR)).build());
            rx.requestKeyFrameNow(KeyFrameMethod.FIR);
            rx.requestKeyFrameNow(KeyFrameMethod.PLI);
            pair.net.deliver();
            pair.right.sendRtcp(new FullIntraRequest(20, List.of(new FullIntraRequest.Entry(VIDEO_SSRC, 0))));
            pair.net.deliver();
            assertEquals(List.of(KeyFrameMethod.FIR, KeyFrameMethod.PLI),
                    requests.stream().map(KeyFrameRequest::method).toList());
            assertEquals(1, stream.statistics().firCount());
            assertEquals(1, stream.statistics().pliCount());
            assertEquals(1, rx.statistics().firCount());
        }

        @Test
        @DisplayName("requests a key frame by the negotiated method: PLI, else FIR, else nothing")
        void negotiatedKeyFrameMethod() throws Exception {
            var pair = new Pair();
            var requests = new ArrayList<KeyFrameRequest>();
            pair.left.createSendStream(video().feedback(Set.of(FeedbackMechanism.FIR, FeedbackMechanism.PLI))
                    .keyFrameRequestListener(requests::add).build());
            var firOnly = pair.receive(videoReceiver().ssrc(VIDEO_SSRC).feedback(Set.of(FeedbackMechanism.FIR))
                    .build());
            assertTrue(firOnly.requestKeyFrame());
            pair.net.deliver();
            assertEquals(List.of(KeyFrameMethod.FIR), requests.stream().map(KeyFrameRequest::method).toList());
            assertEquals(0, firOnly.statistics().pliCount());
        }

        @Test
        @DisplayName("sends no key frame request when the stream negotiated neither PLI nor FIR")
        void noNegotiatedKeyFrameMethod() throws Exception {
            var pair = new Pair();
            var rx = pair.receive(videoReceiver().ssrc(VIDEO_SSRC).feedback(Set.of(FeedbackMechanism.NACK)).build());
            assertFalse(rx.requestKeyFrame());
            pair.net.deliver();
            assertEquals(0, rx.statistics().pliCount());
            assertEquals(0, rx.statistics().firCount());
        }

        @Test
        @DisplayName("records the feedback of each stream in the parley.RtcpFeedback event of the period")
        void feedbackRecorded() throws Exception {
            try (var jfr = JfrCapture.of("parley.RtcpFeedback")) {
                // the events of this pair alone: another session of the JVM may send feedback for the same SSRC
                var connection = "rtc" + java.util.UUID.randomUUID().toString().substring(0, 12);
                var pair = com.github.auties00.parley.diagnostics.LogContext.EMPTY.withConnection(connection)
                        .call(Pair::new);
                var feedback = Set.of(FeedbackMechanism.NACK, FeedbackMechanism.PLI);
                var stream = pair.left.createSendStream(video().feedback(feedback).build());
                var rx = pair.receive(videoReceiver().ssrc(VIDEO_SSRC).feedback(feedback).build());
                rx.requestKeyFrame(KeyFrameMethod.PLI);
                rx.requestRetransmission(List.of(1, 2));
                pair.net.deliver();
                var sent = jfr.await("parley.RtcpFeedback", event -> connection.equals(event.getString("connection"))
                        && "sent".equals(event.getString("direction")) && event.getLong("plis") > 0);
                assertEquals(VIDEO_SSRC, sent.getLong("ssrc"));
                assertEquals("rtp", sent.getString("component"));
                jfr.await("parley.RtcpFeedback", event -> connection.equals(event.getString("connection"))
                        && "sent".equals(event.getString("direction")) && event.getLong("nacks") > 0);
                var received = jfr.await("parley.RtcpFeedback", event -> connection.equals(event.getString(
                        "connection")) && "received".equals(event.getString("direction")) && event.getLong("plis") > 0);
                assertEquals("v", received.getString("mid"));
                assertEquals(1, stream.statistics().pliCount());
            }
        }

        @Test
        @DisplayName("requests retransmissions explicitly and refuses without a known SSRC")
        void explicitNack() throws Exception {
            var pair = new Pair();
            var unknown = pair.right.createReceiveStream(videoReceiver().build());
            assertThrows(IllegalStateException.class, () -> unknown.requestRetransmission(List.of(1)));
            assertThrows(IllegalStateException.class, () -> unknown.requestKeyFrame(KeyFrameMethod.PLI));
            assertThrows(IllegalStateException.class, () -> unknown.requestKeyFrameNow(KeyFrameMethod.PLI));
            var known = pair.right.createReceiveStream(ReceiveStreamConfig.builder(100, 90_000).ssrc(5).build());
            known.requestRetransmission(List.of(1, 2));
            assertEquals(List.of(1, 2), pair.net.right.sentRtcpOf(Nack.class).getFirst().sequences());
        }

        @Test
        @DisplayName("hands congestion feedback to the observer and the rest to the RTCP listener")
        void observer() throws Exception {
            var pair = new Pair();
            var observer = new TestObserver();
            var forwarded = new ArrayList<RtcpPacket>();
            var left = pair.net.session(pair.net.left, 10).extensions(EXTENSIONS).feedbackObserver(observer)
                    .rtcpListener(forwarded::add).build();
            var feedback = new TransportFeedback(20, 1, 0, 0, 0, List.of(TransportFeedback.PacketResult.lost(0)));
            pair.right.sendRtcp(feedback);
            pair.net.deliver();
            assertEquals(List.of(), observer.feedback, "feedback before any packet left names nothing sent");
            assertEquals(1, left.droppedFeedbackCount());
            send(left.createSendStream(video().build()), List.of(payload(1)), 0, true, Map.of(), VIDEO);
            pair.right.sendRtcp(feedback, new Remb(20, 500_000, List.of(1L)),
                    new com.github.auties00.parley.rtp.rtcp.App(1, 20, "TEST", ByteBuffer.allocate(4)));
            pair.net.deliver();
            assertEquals(List.of(feedback), observer.feedback);
            assertEquals(500_000, observer.rembs.getFirst().bitrateBps());
            assertEquals(1, forwarded.size());
            pair.right.close();
            pair.net.deliver();
            assertTrue(forwarded.getLast() instanceof Bye);
        }
    }

    @Nested
    @DisplayName("simulcast and unsignaled streams")
    class Simulcast {
        @Test
        @DisplayName("lets the unhandled-stream listener create one receive stream per RID")
        void sfu() throws Exception {
            var pair = new Pair();
            var high = pair.left.createSendStream(video().rid("h").rtx(RTX_SSRC, 97)
                    .feedback(Set.of(FeedbackMechanism.NACK)).build());
            var low = pair.left.createSendStream(SendStreamConfig.builder("v", 4444, 96, 90_000).rid("l")
                    .rtx(5555, 97).extensions(EXTENSIONS).feedback(Set.of(FeedbackMechanism.NACK)).build());
            var byRid = new java.util.HashMap<String, List<Integer>>();
            var reported = new ArrayList<UnsignaledStream>();
            var right = new RtpSession[1];
            right[0] = pair.net.session(pair.net.right, 30).extensions(EXTENSIONS).unsignaledStreamListener(stream -> {
                reported.add(stream);
                var rid = stream.rid().orElseThrow();
                var rx = right[0].createReceiveStream(videoReceiver().rid(rid).rtxPayloadType(97, 96)
                        .feedback(Set.of(FeedbackMechanism.NACK)).build());
                var list = new ArrayList<Integer>();
                byRid.put(rid, list);
                rx.setPacketReceiver(packet -> list.add(valueOf(packet)));
            }).build();
            var dropped = new HashSet<Integer>();
            pair.net.left.dropRtp = packet -> packet.ssrc() == 4444 && valueOf(packet) == 102
                    && dropped.add(valueOf(packet));
            for (var i = 0; i < 5; i++) {
                send(high, List.of(payload(i)), 3000L * i, true, Map.of(), VIDEO);
                send(low, List.of(payload(100 + i)), 3000L * i, true, Map.of(), VIDEO);
                pair.net.deliver();
            }
            assertEquals(2, reported.size());
            assertEquals(List.of(0, 1, 2, 3, 4), byRid.get("h"));
            assertEquals(new TreeSet<>(List.of(100, 101, 102, 103, 104)), new TreeSet<>(byRid.get("l")));
            assertEquals(1, low.statistics().retransmittedPacketsSent());
        }

        @Test
        @DisplayName("updates routes after renegotiation and stops routing removed streams")
        void routes() throws Exception {
            var pair = new Pair();
            var stream = pair.left.createSendStream(video().build());
            var rx = pair.receive(videoReceiver().build());
            send(stream, List.of(payload(1)), 0, true, Map.of(), VIDEO);
            pair.net.deliver();
            pair.right.updateRoutes(RtpRoutingTable.of(EXTENSIONS, List.of()));
            send(stream, List.of(payload(2)), 3000, true, Map.of(), VIDEO);
            pair.net.deliver();
            assertEquals(List.of(1), values(pair.received));
            pair.right.updateRoutes(RtpRoutingTable.of(EXTENSIONS, List.of(rx)));
            pair.right.removeReceiveStream(rx);
            send(stream, List.of(payload(3)), 6000, true, Map.of(), VIDEO);
            pair.net.deliver();
            assertEquals(List.of(1), values(pair.received));
        }
    }

    @Nested
    @DisplayName("padding")
    class Padding {
        @Test
        @DisplayName("builds RTX padding from the history allocating little beyond the packets themselves")
        void rtxPaddingAllocation() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.left, 10).extensions(EXTENSIONS).build();
            var stream = session.createSendStream(video().rtx(RTX_SSRC, 97)
                    .feedback(Set.of(FeedbackMechanism.NACK)).build());
            for (var i = 0; i < 64; i++) {
                send(stream, List.of(ByteBuffer.allocate(1000)), 3000L * i, true, Map.of(), VIDEO);
            }
            var out = new ArrayList<RtpSession.Outgoing>(64);
            var threads = (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();
            var residual = 0L;
            var produced = 0L;
            for (var round = 0; round < 4_000; round++) {
                out.clear();
                var before = threads.getCurrentThreadAllocatedBytes();
                stream.padding(64 * 1_100, out);
                var allocated = threads.getCurrentThreadAllocatedBytes() - before;
                if (round >= 2_000) {
                    for (var packet : out) {
                        // The packet array itself, with its 16-byte header, rounded to 8 bytes
                        allocated -= (packet.buffer().array().length + 16 + 7) & ~7;
                    }
                    residual += allocated;
                    produced += out.size();
                }
            }
            assertEquals(2_000L * 64, produced);
            var perPacket = residual / produced;
            // What is left is the packet's buffer, its queue entry and a view of the original payload, about 180
            // bytes; copying the payload before writing it, the boxed id list, the optional chain of the RTX payload
            // type and the list of history entries cost over 1,200 bytes more with these 1,000-byte packets
            assertTrue(perPacket < 256, "RTX padding allocated " + perPacket + " bytes a packet beyond its array");
        }

        @Test
        @DisplayName("pads with RTX copies of recent packets, or padding-only packets without RTX")
        void padding() throws Exception {
            for (var rtx : List.of(true, false)) {
                var net = new TestNetwork();
                var sources = new ArrayList<OutgoingPacketScheduler.PaddingSource>();
                var observer = new TestObserver();
                var scheduler = new OutgoingPacketScheduler() {
                    @Override
                    public void schedule(ByteBuffer packet, Priority priority, long ssrc, PacketSink sink) {
                        try {
                            sink.send(packet);
                        } catch (java.io.IOException exception) {
                            throw new AssertionError(exception);
                        }
                    }

                    @Override
                    public void setPaddingSource(PaddingSource source) {
                        sources.add(source);
                    }
                };
                var session = net.session(net.left, 10).extensions(EXTENSIONS).scheduler(scheduler)
                        .feedbackObserver(observer).build();
                var receiver = net.session(net.right, 20).extensions(EXTENSIONS).build();
                var config = video().feedback(Set.of(FeedbackMechanism.NACK));
                var receiveConfig = videoReceiver();
                if (rtx) {
                    config.rtx(RTX_SSRC, 97);
                    receiveConfig.rtxPayloadType(97, 96);
                }
                var stream = session.createSendStream(config.build());
                var delivered = new ArrayList<Integer>();
                receiver.createReceiveStream(receiveConfig.build())
                        .setPacketReceiver(packet -> delivered.add(valueOf(packet)));
                assertEquals(0, sources.getFirst().sendPadding(1000, true));
                send(stream, List.of(payload(1)), 0, true, Map.of(), VIDEO);
                var before = net.left.sentRtp.size();
                var sent = sources.getFirst().sendPadding(500, true);
                assertTrue(sent >= 500 || rtx);
                assertTrue(net.left.sentRtp.size() > before);
                assertTrue(observer.probes > 0);
                net.deliver();
                assertEquals(List.of(1), delivered);
                if (!rtx) {
                    assertTrue(net.left.sentRtp.getLast().paddingLength() > 0);
                    assertTrue(stream.statistics().paddingPacketsSent() >= 2);
                }
            }
        }

        @Test
        @DisplayName("never pads an audio stream, and counts padding and resends in the totals the receiver counts")
        void audioAndAccounting() throws Exception {
            var net = new TestNetwork();
            var sources = new ArrayList<OutgoingPacketScheduler.PaddingSource>();
            var scheduler = new OutgoingPacketScheduler() {
                @Override
                public void schedule(ByteBuffer packet, Priority priority, long ssrc, PacketSink sink) {
                    try {
                        sink.send(packet);
                    } catch (java.io.IOException exception) {
                        throw new AssertionError(exception);
                    }
                }

                @Override
                public void setPaddingSource(PaddingSource source) {
                    sources.add(source);
                }
            };
            var session = net.session(net.left, 10).extensions(EXTENSIONS).scheduler(scheduler).build();
            var receiver = net.session(net.right, 20).extensions(EXTENSIONS).build();
            var audio = session.createSendStream(SendStreamConfig.builder("a", 5, 111, 48_000)
                    .extensions(EXTENSIONS).build());
            var audioRx = receiver.createReceiveStream(ReceiveStreamConfig.builder(111, 48_000).mid("a")
                    .extensions(EXTENSIONS).build());
            for (var i = 0; i < 5; i++) {
                send(audio, List.of(payload(i)), 960L * i, false, Map.of(), AUDIO);
            }
            assertEquals(0, sources.getFirst().sendPadding(5000, true), "padded an audio-only session");
            net.deliver();
            var audioSent = audio.statistics();
            var audioReceived = audioRx.statistics();
            assertEquals(audioReceived.packetsReceived(), audioSent.packetsSent());
            assertEquals(audioReceived.headerBytesReceived(), audioSent.headerBytesSent());
            assertEquals(audioReceived.bytesReceived(), audioSent.bytesSent());

            var video = session.createSendStream(video().feedback(Set.of(FeedbackMechanism.NACK)).build());
            var videoRx = receiver.createReceiveStream(videoReceiver().feedback(Set.of(FeedbackMechanism.NACK))
                    .build());
            var dropped = new int[1];
            net.left.dropRtp = packet -> packet.ssrc() == VIDEO_SSRC && ++dropped[0] == 2;
            for (var i = 0; i < 4; i++) {
                send(video, List.of(payload(i)), 3000L * i, true, Map.of(), VIDEO);
                net.deliver();
            }
            assertTrue(sources.getFirst().sendPadding(600, true) >= 600);
            net.deliver();
            var sent = video.statistics();
            var received = videoRx.statistics();
            assertTrue(sent.paddingPacketsSent() > 0);
            assertEquals(1, sent.retransmittedPacketsSent());
            var onWire = net.left.sentRtp.stream().filter(packet -> packet.ssrc() == VIDEO_SSRC).toList();
            assertEquals(onWire.size(), sent.packetsSent());
            assertEquals(onWire.stream().mapToLong(packet -> packet.length() - packet.payloadLength()).sum(),
                    sent.headerBytesSent());
            assertEquals(onWire.size() - 1, received.packetsReceived(), "every packet but the dropped one");
        }

        @Test
        @DisplayName("pads a forwarded stream without RTX on numbers the forwarded packets never reuse")
        void forwardedPadding() throws Exception {
            var net = new TestNetwork();
            var sources = new ArrayList<OutgoingPacketScheduler.PaddingSource>();
            var scheduler = new OutgoingPacketScheduler() {
                @Override
                public void schedule(ByteBuffer packet, Priority priority, long ssrc, PacketSink sink) {
                    try {
                        sink.send(packet);
                    } catch (java.io.IOException exception) {
                        throw new AssertionError(exception);
                    }
                }

                @Override
                public void setPaddingSource(PaddingSource source) {
                    sources.add(source);
                }
            };
            var session = net.session(net.left, 10).extensions(EXTENSIONS).scheduler(scheduler).build();
            var receiver = net.session(net.right, 20).extensions(EXTENSIONS).build();
            var stream = session.createSendStream(video().build());
            var delivered = new ArrayList<Integer>();
            receiver.createReceiveStream(videoReceiver().build())
                    .setPacketReceiver(packet -> delivered.add(valueOf(packet)));
            var now = net.clock.nanos();
            var upstream = 100;
            for (var value = 1; value <= 9; value++) {
                var source = RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(64)).payloadType(100)
                        .sequence(upstream++).timestamp(1000L * value).ssrc(500).marker(true).payload(payload(value))
                        .finish());
                stream.forward(source, 96, Map.of(), value == 1, now);
                if (value % 3 == 0) {
                    assertTrue(sources.getFirst().sendPadding(600, true) >= 600);
                }
            }
            var sequences = net.left.sentRtp.stream().filter(packet -> packet.ssrc() == VIDEO_SSRC)
                    .map(RtpPacket::sequence).toList();
            assertEquals(sequences.size(), new HashSet<>(sequences).size(), "a sequence number was reused");
            net.deliver();
            assertEquals(List.of(1, 2, 3, 4, 5, 6, 7, 8, 9), delivered);
        }
    }

    /// A scheduler that keeps every packet until released, as a pacer does, and can stall inside [#schedule] on the
    /// first packet scheduled after [#stallNext()].
    static final class HoldingScheduler implements OutgoingPacketScheduler {
        private record Held(ByteBuffer packet, long ssrc, PacketSink sink) {
        }

        private final List<Held> held = new ArrayList<>();
        final List<PaddingSource> sources = new ArrayList<>();
        final java.util.concurrent.CountDownLatch entered = new java.util.concurrent.CountDownLatch(1);
        final java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        private volatile boolean stall;

        void stallNext() {
            stall = true;
        }

        @Override
        public void schedule(ByteBuffer packet, Priority priority, long ssrc, PacketSink sink) {
            if (stall) {
                stall = false;
                entered.countDown();
                try {
                    release.await();
                } catch (InterruptedException exception) {
                    throw new AssertionError(exception);
                }
            }
            synchronized (held) {
                held.add(new Held(packet, ssrc, sink));
            }
        }

        // No @Override, so the test also compiles against a scheduler interface without the method
        public boolean holds(long ssrc) {
            synchronized (held) {
                return held.stream().anyMatch(packet -> packet.ssrc() == ssrc);
            }
        }

        void flush() throws java.io.IOException {
            while (true) {
                Held next;
                synchronized (held) {
                    if (held.isEmpty()) {
                        return;
                    }
                    next = held.removeFirst();
                }
                next.sink().send(next.packet());
            }
        }

        @Override
        public void setPaddingSource(PaddingSource source) {
            sources.add(source);
        }
    }

    /// {@return the media SSRC sequence numbers on the wire, checking each follows the one before it}
    static List<Integer> assertInSequence(TestNetwork net) {
        var sequences = net.left.sentRtp.stream().filter(packet -> packet.ssrc() == VIDEO_SSRC)
                .map(RtpPacket::sequence).toList();
        for (var index = 1; index < sequences.size(); index++) {
            assertEquals((sequences.get(index - 1) + 1) & 0xFFFF, sequences.get(index),
                    "media SSRC sequence numbers on the wire: " + sequences);
        }
        return sequences;
    }

    @Nested
    @DisplayName("media SSRC padding")
    class MediaPadding {
        @Test
        @DisplayName("is refused while the scheduler still holds packets of the stream, so none overtakes them")
        void heldFrame() throws Exception {
            var net = new TestNetwork();
            var scheduler = new HoldingScheduler();
            var session = net.session(net.left, 10).extensions(EXTENSIONS).scheduler(scheduler).build();
            var stream = session.createSendStream(video().fec(new FecConfig.Ulpfec(100, 101, 50)).build());
            send(stream, List.of(payload(1), payload(2)), 0, true, Map.of(), VIDEO);
            scheduler.flush();
            send(stream, List.of(payload(3), payload(4)), 3000, true, Map.of(), VIDEO);
            assertEquals(0, scheduler.sources.getFirst().sendPadding(500, true),
                    "padded while the frame was queued");
            scheduler.flush();
            assertTrue(scheduler.sources.getFirst().sendPadding(500, true) >= 500);
            var sequences = assertInSequence(net);
            assertTrue(sequences.size() > 6, "media, FEC and padding: " + sequences);
        }

        @Test
        @DisplayName("waits for a frame that is numbered but not yet handed to the scheduler")
        void frameBeingDispatched() throws Exception {
            var net = new TestNetwork();
            var scheduler = new HoldingScheduler();
            var session = net.session(net.left, 10).extensions(EXTENSIONS).scheduler(scheduler).build();
            var stream = session.createSendStream(video().fec(new FecConfig.Ulpfec(100, 101, 50)).build());
            send(stream, List.of(payload(1)), 0, true, Map.of(), VIDEO);
            scheduler.flush();
            scheduler.stallNext();
            var sender = Thread.ofVirtual().start(() -> {
                try {
                    send(stream, List.of(payload(2), payload(3)), 3000, true, Map.of(), VIDEO);
                } catch (java.io.IOException exception) {
                    throw new java.io.UncheckedIOException(exception);
                }
            });
            assertTrue(scheduler.entered.await(10, java.util.concurrent.TimeUnit.SECONDS));
            var padded = new int[]{-1};
            var padder = Thread.ofVirtual().start(() -> {
                try {
                    padded[0] = scheduler.sources.getFirst().sendPadding(500, true);
                } catch (java.io.IOException exception) {
                    throw new java.io.UncheckedIOException(exception);
                }
            });
            // Gives the padding request time to overtake the stalled frame if anything lets it
            padder.join(Duration.ofMillis(300));
            scheduler.release.countDown();
            sender.join(Duration.ofSeconds(10));
            padder.join(Duration.ofSeconds(10));
            assertFalse(sender.isAlive());
            assertFalse(padder.isAlive());
            assertEquals(0, padded[0], "padded while the frame was being handed to the scheduler");
            scheduler.flush();
            assertInSequence(net);
        }
    }

    /// Records what a congestion controller would see.
    static final class TestObserver implements TransportFeedbackObserver {
        final List<Integer> sequences = new ArrayList<>();
        final List<TransportFeedback> feedback = new ArrayList<>();
        final List<Remb> rembs = new ArrayList<>();
        final List<List<ReceptionReport>> reports = new ArrayList<>();
        final List<Long> rtts = new ArrayList<>();
        final List<Long> roundTrips = new ArrayList<>();
        int probes;

        @Override
        public void onPacketSent(SentPacket packet) {
            sequences.add(packet.transportSequence());
            if (packet.priority() == OutgoingPacketScheduler.Priority.PADDING) {
                probes++;
            }
        }

        @Override
        public void onTransportFeedback(TransportFeedback feedback, long arrivalNanos) {
            this.feedback.add(feedback);
        }

        @Override
        public void onRemb(Remb remb, long arrivalNanos) {
            rembs.add(remb);
        }

        @Override
        public void onReceptionReports(List<ReceptionReport> reports, long rttNanos, long arrivalNanos) {
            this.reports.add(reports);
            rtts.add(rttNanos);
        }

        @Override
        public void onRoundTripTime(long rttNanos, long arrivalNanos) {
            roundTrips.add(rttNanos);
        }
    }

    /// Copies a buffer's remaining bytes.
    static final class TestBytes {
        static byte[] of(ByteBuffer buffer) {
            var out = new byte[buffer.remaining()];
            buffer.duplicate().get(out);
            return out;
        }
    }

    @Test
    @DisplayName("runs its RTCP timer on its own thread and stops it on close")
    void timerThread() throws Exception {
        var net = new TestNetwork();
        var threads = new ArrayList<Thread>();
        var session = RtpSession.builder(net.left).clock(System::nanoTime)
                .rtcp(new RtcpConfig(true, true, false, Duration.ofMillis(100), Duration.ZERO, 2_000_000))
                .threadFactory(runnable -> {
                    var thread = Thread.ofVirtual().unstarted(runnable);
                    threads.add(thread);
                    return thread;
                }).build();
        var deadline = System.nanoTime() + 5_000_000_000L;
        while (net.left.sentRtcp.isEmpty() && System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
        assertFalse(net.left.sentRtcp.isEmpty());
        session.close();
        threads.getFirst().join(5_000);
        assertFalse(threads.getFirst().isAlive());
    }

    @Test
    @DisplayName("parses only RtpFormatException-free packets and counts malformed ones")
    void malformed() throws RtpFormatException {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).build();
        net.right.rtpReceiver.receive(ByteBuffer.wrap(new byte[]{1, 2, 3}), 0);
        net.right.rtcpReceiver.receive(ByteBuffer.wrap(new byte[]{(byte) 0x80, (byte) 201, 0, 5}), 0);
        assertEquals(1, session.malformedRtpCount());
        assertEquals(1, session.malformedRtcpCount());
        assertTrue(RtpPacket.parse(raw(1)).extension(1).isPresent());
        assertEquals(Optional.empty(), session.remoteCname(1));
    }
}
