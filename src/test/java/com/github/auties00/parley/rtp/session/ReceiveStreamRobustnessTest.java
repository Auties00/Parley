package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.extension.Mid;
import com.github.auties00.parley.rtp.rtcp.Bye;
import com.github.auties00.parley.rtp.rtcp.PictureLossIndication;
import com.github.auties00.parley.rtp.rtcp.ReceiverReport;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static com.github.auties00.parley.rtp.session.RtpSessionTest.EXTENSIONS;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.VIDEO_SSRC;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.videoReceiver;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers how a receive stream copes with what its peer and its own receiver do: a peer that changes the SSRC of its
/// source, a receiver that throws an `Error`, a session that closes while deliveries wait for their
/// turn, and key frame requests passed on in bulk.
@DisplayName("receive stream robustness")
class ReceiveStreamRobustnessTest {
    private static ByteBuffer packet(long ssrc, String mid, int sequence) {
        return RtpPacketWriter.into(ByteBuffer.allocate(64)).ssrc(ssrc).payloadType(96).sequence(sequence & 0xFFFF)
                .timestamp(3000L * sequence).extension(1, new Mid(mid).encode())
                .payload(ByteBuffer.wrap(new byte[]{1})).finish();
    }

    private static ByteBuffer rtcp(RtcpPacket... packets) {
        return RtcpPacket.encodeCompound(List.of(packets), 0);
    }

    @Nested
    @DisplayName("source changes")
    class SourceChanges {
        private final TestNetwork net = new TestNetwork();
        private final RtpSession session = net.session(net.right, 20).extensions(EXTENSIONS).build();
        private final List<Long> received = Collections.synchronizedList(new ArrayList<>());

        private RtpReceiveStream stream(ReceiveStreamConfig config) {
            var stream = session.createReceiveStream(config);
            stream.setPacketReceiver(packet -> received.add(packet.ssrc() << 16 | packet.sequence()));
            return stream;
        }

        private void receive(long ssrc, int from, int to) {
            for (var sequence = from; sequence < to; sequence++) {
                net.clock.advanceMillis(20);
                net.right.rtpReceiver.receive(packet(ssrc, "v", sequence), net.clock.nanos());
            }
        }

        @Test
        @DisplayName("follows the SSRC the peer moves its MID to after a BYE for the old one")
        void afterBye() {
            var stream = stream(videoReceiver().build());
            receive(100, 1, 11);
            net.right.rtcpReceiver.receive(rtcp(new ReceiverReport(100, List.of()), new Bye(List.of(100L), Optional.empty())), net.clock.nanos());
            receive(200, 5000, 5010);
            var statistics = stream.statistics();
            assertEquals(200, statistics.ssrc().orElseThrow());
            assertEquals(20, received.size(), "every packet of the new SSRC is delivered");
            assertEquals(200L << 16 | 5009, received.getLast());
            assertEquals(10, statistics.packetsReceived(), "the counters start afresh with the new SSRC");
            assertEquals(0, statistics.packetsLost(), "the jump to the new sequence is not loss");
            assertEquals(0, statistics.packetsDiscarded());
            assertEquals(1L, stream.counters().get("ssrcChanges"));
        }

        @Test
        @DisplayName("follows a new SSRC once the old one has been silent for half a second, without a BYE")
        void afterSilence() {
            var stream = stream(videoReceiver().build());
            receive(100, 1, 11);
            net.clock.advanceMillis(500);
            receive(200, 7, 12);
            assertEquals(200, stream.statistics().ssrc().orElseThrow());
            assertEquals(15, received.size());
        }

        @Test
        @DisplayName("follows the SSRC of a source that restarts on a signaled stream, until a renegotiation")
        void signaled() {
            var stream = stream(videoReceiver().ssrc(100).build());
            receive(100, 1, 4);
            net.right.rtcpReceiver.receive(rtcp(new ReceiverReport(100, List.of()), new Bye(List.of(100L), Optional.empty())), net.clock.nanos());
            receive(200, 1, 4);
            assertEquals(200, stream.statistics().ssrc().orElseThrow());
            assertEquals(6, received.size());
        }

        @Test
        @DisplayName("drops a retransmission of the old source that arrives on the RTX SSRC after the change")
        void staleRetransmission() {
            var stream = stream(videoReceiver().rtxPayloadType(97, 96).build());
            receive(100, 1, 11);
            net.right.rtcpReceiver.receive(rtcp(new ReceiverReport(100, List.of()),
                    new Bye(List.of(100L), Optional.empty())), net.clock.nanos());
            receive(200, 30_000, 30_010);
            net.right.rtpReceiver.receive(rtx(300, 5), net.clock.nanos());
            assertEquals(20, received.size(), "the old source's packet 5 is not delivered into the new one");
            net.right.rtpReceiver.receive(rtx(300, 30_005), net.clock.nanos());
            assertEquals(20, received.size(), "a duplicate of the new source's packet is dropped as one");
            assertEquals(0, stream.statistics().retransmittedPacketsReceived(),
                    "neither the stale packet nor the duplicate counts as a retransmission");
        }

        private static ByteBuffer rtx(long ssrc, int originalSequence) {
            return RtpPacketWriter.into(ByteBuffer.allocate(64)).ssrc(ssrc).payloadType(97).sequence(7)
                    .timestamp(0).extension(1, new Mid("v").encode())
                    .payload(ByteBuffer.wrap(new byte[]{(byte) (originalSequence >> 8), (byte) originalSequence, 1}))
                    .finish();
        }

        @Test
        @DisplayName("keeps the live source while another SSRC interleaves on its MID")
        void concurrentSources() {
            var stream = stream(videoReceiver().build());
            for (var sequence = 1; sequence < 40; sequence++) {
                net.clock.advanceMillis(20);
                net.right.rtpReceiver.receive(packet(100, "v", sequence), net.clock.nanos());
                net.right.rtpReceiver.receive(packet(200, "v", sequence + 9000), net.clock.nanos());
            }
            assertEquals(100, stream.statistics().ssrc().orElseThrow());
            assertEquals(39, received.size());
            assertTrue(received.stream().allMatch(value -> value >>> 16 == 100));
            assertEquals(39, stream.statistics().packetsDiscarded());
        }
    }

    @Nested
    @DisplayName("delivery turns")
    class DeliveryTurns {
        @Test
        @Timeout(20)
        @DisplayName("delivers the other streams' timer releases and later packets after a receiver throws an Error")
        void receiverError() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.right, 20).extensions(EXTENSIONS).build();
            var failing = session.createReceiveStream(videoReceiver().reorderDelay(Duration.ofMillis(100)).build());
            var healthy = session.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).mid("w")
                    .extensions(EXTENSIONS).reorderDelay(Duration.ofMillis(100)).build());
            var throwing = new boolean[]{false};
            failing.setPacketReceiver(packet -> {
                if (throwing[0]) {
                    throw new AssertionError("a receiver that fails");
                }
            });
            var received = Collections.synchronizedList(new ArrayList<Integer>());
            healthy.setPacketReceiver(packet -> received.add(packet.sequence()));
            for (var sequence : List.of(1, 3)) {
                net.right.rtpReceiver.receive(packet(100, "v", sequence), net.clock.nanos());
                net.right.rtpReceiver.receive(packet(200, "w", sequence), net.clock.nanos());
            }
            throwing[0] = true;
            net.clock.advanceMillis(200);
            assertThrows(AssertionError.class, session::tick);
            assertEquals(List.of(1, 3), received, "the healthy stream's timer release was handed over too");
            var reader = Thread.ofPlatform().daemon(true).start(() -> net.right.rtpReceiver.receive(packet(200, "w", 4),
                    net.clock.nanos()));
            reader.join(5_000);
            assertFalse(reader.isAlive(), "a later packet waits for a turn that never comes");
            assertEquals(List.of(1, 3, 4), received);
            session.close();
        }

        @Test
        @Timeout(20)
        @DisplayName("passes over an abandoned turn, so the work sealed after it is delivered")
        void abandoned() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.right, 20).extensions(EXTENSIONS).build();
            var stream = session.createReceiveStream(videoReceiver().build());
            var received = Collections.synchronizedList(new ArrayList<Integer>());
            stream.setPacketReceiver(packet -> received.add(packet.sequence()));
            var first = sealed(session, stream, 1);
            var second = sealed(session, stream, 2);
            var third = sealed(session, stream, 3);
            var waiting = Thread.ofPlatform().daemon(true).start(() -> stream.deliver(third));
            stream.abandon(second);
            stream.deliver(first);
            waiting.join(5_000);
            assertFalse(waiting.isAlive());
            assertEquals(List.of(1, 3), received);
            stream.abandon(first);
            stream.abandon(third);
            var fourth = sealed(session, stream, 4);
            stream.deliver(fourth);
            assertEquals(List.of(1, 3, 4), received, "abandoning delivered work does nothing");
            session.close();
        }

        @Test
        @Timeout(20)
        @DisplayName("releases a delivery waiting for its turn when the session closes")
        void closeReleases() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.right, 20).extensions(EXTENSIONS).build();
            var stream = session.createReceiveStream(videoReceiver().build());
            var received = Collections.synchronizedList(new ArrayList<Integer>());
            stream.setPacketReceiver(packet -> received.add(packet.sequence()));
            sealed(session, stream, 1);
            var stranded = sealed(session, stream, 2);
            var waiting = Thread.ofPlatform().daemon(true).start(() -> stream.deliver(stranded));
            while (waiting.getState() != Thread.State.WAITING) {
                Thread.onSpinWait();
            }
            session.close();
            waiting.join(5_000);
            assertFalse(waiting.isAlive(), "the waiting delivery outlived the session");
            assertTrue(received.isEmpty());
        }

        private static RtpReceiveStream.Work sealed(RtpSession session, RtpReceiveStream stream, int sequence) {
            var work = new RtpReceiveStream.Work();
            try {
                work.addDelivery(RtpPacket.parse(packet(VIDEO_SSRC, "v", sequence)));
            } catch (Exception exception) {
                throw new AssertionError(exception);
            }
            var lock = session.lock();
            lock.lock();
            try {
                stream.seal(work);
            } finally {
                lock.unlock();
            }
            return work;
        }
    }

    @Nested
    @DisplayName("key frame requests")
    class KeyFrames {
        @Test
        @DisplayName("coalesces requests that name their method, and sends at once only when asked to")
        void coalescedByMethod() throws Exception {
            var pair = new RtpSessionTest.Pair();
            var rx = pair.receive(videoReceiver().ssrc(VIDEO_SSRC).feedback(Set.of(FeedbackMechanism.PLI)).build());
            for (var request = 0; request < 10; request++) {
                rx.requestKeyFrame(KeyFrameMethod.PLI);
            }
            assertEquals(1, pair.net.right.sentRtcpOf(PictureLossIndication.class).size(),
                    "ten subscriber requests passed on within 300 ms send one PLI");
            assertFalse(rx.requestKeyFrame(KeyFrameMethod.PLI));
            rx.requestKeyFrameNow(KeyFrameMethod.PLI);
            assertEquals(2, pair.net.right.sentRtcpOf(PictureLossIndication.class).size());
            pair.net.clock.advanceMillis(300);
            assertTrue(rx.requestKeyFrame(KeyFrameMethod.PLI));
            assertEquals(3, rx.statistics().pliCount());
        }
    }
}
