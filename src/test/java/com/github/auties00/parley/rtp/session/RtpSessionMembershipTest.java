package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.bytes.PacketArrivalSink;
import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.extension.Mid;
import com.github.auties00.parley.rtp.rtcp.Bye;
import com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback;
import com.github.auties00.parley.rtp.rtcp.ExtendedReport;
import com.github.auties00.parley.rtp.rtcp.FullIntraRequest;
import com.github.auties00.parley.rtp.rtcp.Nack;
import com.github.auties00.parley.rtp.rtcp.ReceiverReport;
import com.github.auties00.parley.rtp.rtcp.ReceptionReport;
import com.github.auties00.parley.rtp.rtcp.Remb;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import com.github.auties00.parley.rtp.rtcp.SourceDescription;
import com.github.auties00.parley.rtp.rtcp.TransportFeedback;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.OptionalInt;
import java.util.function.Consumer;
import java.util.Random;
import java.util.Set;
import java.util.TreeSet;

import static com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.VIDEO;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.EXTENSIONS;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.Pair;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.VIDEO_SSRC;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.payload;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.send;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.valueOf;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.values;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.video;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.videoReceiver;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers what a session does with peer-chosen SSRCs: the bounded member table, SSRC collisions and loops, leaving
/// with BYE, feedback plausibility, forwarding, FEC schemes and the stream statistics, driven over [TestNetwork] by
/// packets injected as the remote side.
@DisplayName("RTP session membership and forwarding")
class RtpSessionMembershipTest {
    static ByteBuffer rtp(long ssrc, int sequence) {
        return RtpPacketWriter.into(ByteBuffer.allocate(64)).payloadType(96).sequence(sequence & 0xFFFF)
                .timestamp(sequence * 3000L).ssrc(ssrc).payload(ByteBuffer.wrap(new byte[]{1, 2, 3})).finish();
    }

    static ByteBuffer rtcp(RtcpPacket... packets) {
        return RtcpPacket.encodeCompound(List.of(packets), 0);
    }

    static void injectRtp(TestNetwork net, ByteBuffer packet) {
        net.left.rtpReceiver.receive(packet, net.clock.nanos());
    }

    static void injectRtcp(TestNetwork net, RtcpPacket... packets) {
        net.left.rtcpReceiver.receive(rtcp(packets), net.clock.nanos());
    }

    static <T> List<T> lastCompoundOf(TestNetwork.Endpoint endpoint, Class<T> type) {
        var compound = endpoint.sentRtcp.getLast();
        return compound.stream().filter(type::isInstance).map(type::cast).toList();
    }

    @Nested
    @DisplayName("member table")
    class Members {
        @Test
        @DisplayName("stays bounded under 20,000 packets from random SSRCs (correctness-M1 probe)")
        void bounded() {
            var net = new TestNetwork();
            var session = net.session(net.left, 10).build();
            // seed: a bound under 20,000 packets, whose count is the contract
            var random = new Random(31);
            for (var i = 0; i < 20_000; i++) {
                var chunks = new ArrayList<SourceDescription.Chunk>();
                for (var c = 0; c < 10; c++) {
                    chunks.add(SourceDescription.ofCname(random.nextInt() & 0xFFFFFFFFL, "x").chunks().getFirst());
                }
                injectRtcp(net, new ReceiverReport(random.nextInt() & 0xFFFFFFFFL, List.of()),
                        new SourceDescription(chunks), new ExtendedReport(random.nextInt() & 0xFFFFFFFFL,
                                List.of(new ExtendedReport.ReceiverReferenceTime(random.nextLong()))));
                injectRtp(net, rtp(random.nextInt() & 0xFFFFFFFFL, i));
                if (i % 1000 == 0) {
                    net.clock.advanceMillis(100);
                }
            }
            assertTrue(session.memberTableSize() <= MemberTable.CAPACITY, "members: " + session.memberTableSize());
            session.close();
        }

        @Test
        @DisplayName("records a CNAME only for a member heard in RTP, and keeps the first one of a contested SSRC")
        void cnames() {
            var net = new TestNetwork();
            var session = net.session(net.left, 10).build();
            injectRtcp(net, new ReceiverReport(500, List.of()), SourceDescription.ofCname(500, "only-rtcp"));
            assertTrue(session.remoteCname(500).isEmpty());
            injectRtp(net, rtp(77, 1));
            injectRtcp(net, new ReceiverReport(500, List.of()), SourceDescription.ofCname(77, "first"));
            injectRtcp(net, new ReceiverReport(500, List.of()), SourceDescription.ofCname(77, "second"));
            assertEquals("first", session.remoteCname(77).orElseThrow());
            assertEquals(1, session.thirdPartyCollisionCount());
        }

        @Test
        @DisplayName("forgets members after the member timeout")
        void expiry() {
            var net = new TestNetwork();
            var session = net.session(net.left, 10).build();
            for (var ssrc = 1; ssrc <= 100; ssrc++) {
                injectRtp(net, rtp(1000 + ssrc, ssrc));
            }
            assertEquals(100, session.memberTableSize());
            net.clock.advanceMillis(RtpSession.MEMBER_TIMEOUT_NANOS / 1_000_000 + 1);
            session.tick();
            assertEquals(0, session.memberTableSize());
        }

        @Test
        @DisplayName("answers at most 31 receiver reference times per report")
        void referenceTimes() {
            var net = new TestNetwork();
            var session = net.session(net.left, 10).build();
            for (var ssrc = 1; ssrc <= 100; ssrc++) {
                injectRtcp(net, new ReceiverReport(ssrc, List.of()), new ExtendedReport(ssrc,
                        List.of(new ExtendedReport.ReceiverReferenceTime(ssrc * 1000L))));
            }
            net.clock.advanceMillis(5_000);
            session.tick();
            var dlrr = net.left.sentRtcpOf(ExtendedReport.class).stream()
                    .flatMap(report -> report.blocks().stream())
                    .filter(block -> block instanceof ExtendedReport.Dlrr)
                    .map(block -> ((ExtendedReport.Dlrr) block).entries().size())
                    .toList();
            assertEquals(List.of(RtpSession.MAX_DLRR_ENTRIES), dlrr);
        }

        @Test
        @DisplayName("bounds the FIR sequence numbers it remembers per requester")
        void firRequesters() {
            var net = new TestNetwork();
            var session = net.session(net.left, 10).build();
            var stream = session.createSendStream(video().feedback(Set.of(FeedbackMechanism.FIR)).build());
            for (var requester = 1; requester <= 500; requester++) {
                injectRtcp(net, new ReceiverReport(requester, List.of()),
                        new FullIntraRequest(requester, List.of(new FullIntraRequest.Entry(VIDEO_SSRC, 1))));
            }
            assertTrue(stream.firRequesters() <= RtpSendStream.MAX_FIR_REQUESTERS);
            assertEquals(500, stream.statistics().firCount());
        }
    }

    @Nested
    @DisplayName("SSRC collisions")
    class Collisions {
        @Test
        @DisplayName("moves a stream whose SSRC a remote packet carries, announcing the old one in RR, SDES and BYE")
        void rtpCollision() {
            var net = new TestNetwork();
            var changes = new ArrayList<SsrcChange>();
            var session = net.session(net.left, 10).ssrcChangedListener(changes::add).build();
            var stream = session.createSendStream(video().build());
            injectRtp(net, rtp(VIDEO_SSRC, 1));
            assertEquals(1, changes.size());
            assertEquals(VIDEO_SSRC, changes.getFirst().oldSsrc());
            assertEquals(changes.getFirst().newSsrc(), stream.config().ssrc());
            assertEquals(1, lastCompoundOf(net.left, ReceiverReport.class).size());
            assertEquals(1, lastCompoundOf(net.left, SourceDescription.class).size());
            assertEquals(List.of(VIDEO_SSRC), lastCompoundOf(net.left, Bye.class).getFirst().ssrcs());

            injectRtp(net, rtp(stream.config().ssrc(), 2));
            assertEquals(1, changes.size(), "a second collision inside the hold-off is ignored");
            assertEquals(1, session.ignoredCollisionCount());
            net.clock.advanceMillis(RtpSession.COLLISION_HOLDOFF_NANOS / 1_000_000 + 1);
            injectRtp(net, rtp(stream.config().ssrc(), 3));
            assertEquals(2, changes.size());
            assertEquals(2, session.collisionCount());
        }

        @Test
        @DisplayName("renumbers at most MAX_COLLISION_CHANGES times a minute and retires every SSRC it leaves")
        void collisionBudget() {
            var net = new TestNetwork();
            var changes = new ArrayList<SsrcChange>();
            var session = net.session(net.left, 10).ssrcChangedListener(changes::add).build();
            var stream = session.createSendStream(video().build());
            // a peer that collides with the current SSRC as soon as the hold-off allows, for ten minutes
            var holdoffMillis = RtpSession.COLLISION_HOLDOFF_NANOS / 1_000_000 + 1;
            var attempts = (int) (600_000 / holdoffMillis);
            for (var attempt = 0; attempt < attempts; attempt++) {
                injectRtp(net, rtp(stream.config().ssrc(), attempt));
                net.clock.advanceMillis(holdoffMillis);
            }
            assertTrue(changes.size() <= 10 * RtpSession.MAX_COLLISION_CHANGES, changes.size() + " SSRC changes");
            assertTrue(changes.size() >= 9 * RtpSession.MAX_COLLISION_CHANGES, changes.size() + " SSRC changes");
            assertEquals(attempts - changes.size(), session.ignoredCollisionCount());
            assertEquals(changes.stream().map(SsrcChange::oldSsrc).toList(), net.left.retired);
            assertEquals(changes.size(), session.retiredSsrcCount());
            assertEquals(0, session.retiredSequenceCount(), "sequence numbers kept for retired SSRCs");
            var left = changes.getFirst().oldSsrc();
            assertThrows(IllegalArgumentException.class,
                    () -> session.createSendStream(SendStreamConfig.builder("1", left, 96, 90_000).build()));
        }

        @Test
        @DisplayName("treats its own CNAME on a local SSRC as a loop, and drops looped RTP afterwards")
        void loop() {
            var net = new TestNetwork();
            var changes = new ArrayList<SsrcChange>();
            var session = net.session(net.left, 10).ssrcChangedListener(changes::add).build();
            session.createSendStream(video().build());
            injectRtcp(net, new ReceiverReport(VIDEO_SSRC, List.of()), SourceDescription.ofCname(VIDEO_SSRC, "left"));
            injectRtp(net, rtp(VIDEO_SSRC, 1));
            assertTrue(changes.isEmpty());
            assertEquals(2, session.loopedPacketCount());
        }

        @Test
        @DisplayName("moves the feedback SSRC of a session without send streams")
        void localSsrc() {
            var net = new TestNetwork();
            var changes = new ArrayList<SsrcChange>();
            var session = net.session(net.left, 10).ssrcChangedListener(changes::add).build();
            injectRtcp(net, new ReceiverReport(10, List.of()), SourceDescription.ofCname(10, "someone-else"));
            assertEquals(List.of(new SsrcChange(10, session.localSsrc())), changes);
        }

        @Test
        @DisplayName("changes SSRC on request, refusing an SSRC another local stream uses")
        void changeSsrc() throws Exception {
            var net = new TestNetwork();
            var changes = new ArrayList<SsrcChange>();
            var session = net.session(net.left, 10).ssrcChangedListener(changes::add).build();
            var stream = session.createSendStream(video().build());
            session.createSendStream(SendStreamConfig.builder("a", 4242, 111, 48_000).build());
            send(stream, List.of(payload(1)), 0, true, Map.of(), VIDEO);
            stream.changeSsrc(9999);
            assertEquals(List.of(new SsrcChange(VIDEO_SSRC, 9999)), changes);
            assertEquals(List.of(VIDEO_SSRC), lastCompoundOf(net.left, Bye.class).getFirst().ssrcs());
            assertEquals(0, stream.statistics().packetsSent());
            send(stream, List.of(payload(2)), 3000, true, Map.of(), VIDEO);
            assertEquals(9999, net.left.sentRtp.getLast().ssrc());
            assertThrows(IllegalArgumentException.class, () -> stream.changeSsrc(4242));
        }
    }

    @Nested
    @DisplayName("leaving")
    class Leaving {
        @Test
        @DisplayName("announces a removed stream's media, RTX and FlexFEC SSRCs with RR and CNAME, then drops its sends")
        void removal() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.left, 10).build();
            var stream = session.createSendStream(video().rtx(2222, 97)
                    .fec(new FecConfig.Flexfec(98, 3333, false, 50)).build());
            send(stream, List.of(payload(1)), 0, true, Map.of(), VIDEO);
            session.removeSendStream(stream);
            var compound = net.left.sentRtcp.getLast();
            assertTrue(compound.getFirst() instanceof ReceiverReport);
            assertTrue(compound.get(1) instanceof SourceDescription description
                    && description.chunks().getFirst().find(SourceDescription.Item.CNAME).orElseThrow().equals("left"));
            assertEquals(List.of(VIDEO_SSRC, 2222L, 3333L), ((Bye) compound.get(2)).ssrcs());
            var before = net.left.sentRtp.size();
            send(stream, List.of(payload(1)), 0, true, Map.of(), VIDEO);
            assertEquals(before, net.left.sentRtp.size());
            assertEquals(1, stream.droppedPackets());
        }

        @Test
        @DisplayName("drops the packets a pacer still held for a removed stream instead of sending them after its BYE")
        void heldAfterBye() throws Exception {
            var net = new TestNetwork();
            var held = new ArrayList<Map.Entry<ByteBuffer, OutgoingPacketScheduler.PacketSink>>();
            OutgoingPacketScheduler holding = (packet, priority, ssrc, sink) -> held.add(Map.entry(packet, sink));
            var session = net.session(net.left, 10).scheduler(holding).build();
            var stream = session.createSendStream(video().build());
            send(stream, List.of(payload(1), payload(2), payload(3)), 0, true, Map.of(), VIDEO);
            assertEquals(3, held.size());
            held.getFirst().getValue().send(held.getFirst().getKey());
            assertEquals(1, net.left.sentRtp.size());
            session.removeSendStream(stream);
            assertTrue(net.left.sentRtcpOf(Bye.class).stream().anyMatch(bye -> bye.ssrcs().contains(VIDEO_SSRC)));
            for (var entry : held.subList(1, held.size())) {
                entry.getValue().send(entry.getKey());
            }
            assertEquals(1, net.left.sentRtp.size(), "RTP left after the BYE");
            assertEquals(2, stream.droppedPackets());
            assertEquals(1, stream.statistics().packetsSent());
        }

        @Test
        @DisplayName("splits the closing BYE into packets of at most 31 sources")
        void byeSplit() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.left, 10).build();
            for (var i = 0; i < 12; i++) {
                var stream = session.createSendStream(SendStreamConfig.builder("m" + i, 100 + i * 3, 96, 90_000)
                        .rtx(101 + i * 3, 97).fec(new FecConfig.Flexfec(98, 102 + i * 3, false, 50)).build());
                send(stream, List.of(payload(1)), 0, true, Map.of(), VIDEO);
            }
            session.close();
            var byes = net.left.sentRtcp.stream().flatMap(List::stream).filter(Bye.class::isInstance)
                    .map(packet -> ((Bye) packet).ssrcs().size()).toList();
            assertEquals(List.of(31, 5), byes);
        }

        @Test
        @DisplayName("delays the BYE by the reconsideration timer in a session of more than 50 members")
        void reconsideration() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.left, 10).build();
            var stream = session.createSendStream(video().build());
            send(stream, List.of(payload(1)), 0, true, Map.of(), VIDEO);
            for (var ssrc = 1; ssrc <= 60; ssrc++) {
                injectRtp(net, rtp(5000 + ssrc, ssrc));
            }
            var before = net.left.sentRtcp.size();
            session.removeSendStream(stream);
            assertEquals(before, net.left.sentRtcp.size());
            assertEquals(1, session.pendingByeCount());
            net.clock.advanceMillis(10_000);
            session.tick();
            assertEquals(0, session.pendingByeCount());
            assertTrue(net.left.sentRtcpOf(Bye.class).stream().anyMatch(bye -> bye.ssrcs().contains(VIDEO_SSRC)));
        }
        @Test
        @DisplayName("sends every BYE at once on close, in a session of more than 50 members, before the transport goes")
        void closeFlushesByes() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.left, 10).build();
            var removed = session.createSendStream(video().build());
            var kept = session.createSendStream(SendStreamConfig.builder("k", 4242, 96, 90_000).build());
            send(removed, List.of(payload(1)), 0, true, Map.of(), VIDEO);
            for (var ssrc = 1; ssrc <= 60; ssrc++) {
                injectRtp(net, rtp(5000 + ssrc, ssrc));
            }
            session.removeSendStream(removed);
            assertEquals(1, session.pendingByeCount());
            session.close();
            assertEquals(0, session.pendingByeCount());
            var left = net.left.sentRtcpOf(Bye.class).stream().flatMap(bye -> bye.ssrcs().stream()).toList();
            assertTrue(left.contains(VIDEO_SSRC), "the removed stream's BYE was not sent: " + left);
            assertTrue(left.contains(kept.ssrc()), "the closing BYE was not sent: " + left);
        }
    }

    @Nested
    @DisplayName("compound splitting")
    class Splitting {
        private static final RtcpConfig FULL = new RtcpConfig(true, false, true, Duration.ofSeconds(1), Duration.ZERO,
                2_000_000);

        private static List<RtcpPacket> nacks(int count) {
            var nacks = new ArrayList<RtcpPacket>();
            for (var i = 0; i < count; i++) {
                var sequences = new ArrayList<Integer>();
                for (var j = 0; j < 40; j++) {
                    sequences.add((i * 40 + j) * 17 & 0xFFFF);
                }
                nacks.add(new Nack(10, 7000 + i, sequences));
            }
            return nacks;
        }

        private static ReceiverReport report(long ssrc, int blocks) {
            var reports = new ArrayList<ReceptionReport>();
            for (var i = 0; i < blocks; i++) {
                reports.add(new ReceptionReport(9000 + i, 0, 0, i, 0, 0, 0));
            }
            return new ReceiverReport(ssrc, reports);
        }

        private static void assertCompound(List<RtcpPacket> compound) {
            var reports = 0;
            while (reports < compound.size() && (compound.get(reports) instanceof ReceiverReport
                    || compound.get(reports) instanceof com.github.auties00.parley.rtp.rtcp.SenderReport)) {
                reports++;
            }
            assertTrue(reports > 0, "a compound packet must start with a report: " + compound);
            assertTrue(reports < compound.size() && compound.get(reports) instanceof SourceDescription description
                            && description.chunks().getFirst().find(SourceDescription.Item.CNAME).isPresent(),
                    "the reports must be followed by an SDES CNAME: " + compound);
        }

        @Test
        @DisplayName("starts every piece of an oversized feedback compound with a report and the SDES CNAME")
        void feedbackPieces() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.left, 10).rtcp(FULL).build();
            net.left.sentRtcp.clear();
            var nacks = nacks(30);
            session.sendRtcp(nacks.toArray(RtcpPacket[]::new));
            assertTrue(net.left.sentRtcp.size() > 1);
            net.left.sentRtcp.forEach(Splitting::assertCompound);
            assertEquals(nacks, net.left.sentRtcp.stream().flatMap(List::stream).filter(Nack.class::isInstance)
                    .toList());
            for (var compound : net.left.sentRtcp) {
                var bytes = compound.stream().mapToInt(RtcpPacket::encodedLength).sum();
                assertTrue(bytes <= RtpSession.MAX_COMPOUND_BYTES, "piece of " + bytes + " bytes");
            }
        }

        @Test
        @DisplayName("cuts a run of reports between reports, following each piece with the SDES CNAME")
        void reportPieces() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.left, 10).rtcp(FULL).build();
            net.left.sentRtcp.clear();
            session.sendRtcp(report(10, 31), report(10, 31), report(10, 20), SourceDescription.ofCname(10, "left"));
            assertEquals(3, net.left.sentRtcp.size());
            net.left.sentRtcp.forEach(Splitting::assertCompound);
            assertEquals(82, net.left.sentRtcp.stream().flatMap(List::stream).filter(ReceiverReport.class::isInstance)
                    .mapToInt(report -> ((ReceiverReport) report).reports().size()).sum());
        }

        @Test
        @DisplayName("adds no report or SDES to the pieces of reduced-size feedback once a compound packet went out")
        void reducedSize() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.left, 10).build();
            session.sendRtcp(new ReceiverReport(10, List.of()), SourceDescription.ofCname(10, "left"));
            net.left.sentRtcp.clear();
            var nacks = nacks(30);
            session.sendRtcp(nacks.toArray(RtcpPacket[]::new));
            assertTrue(net.left.sentRtcp.size() > 1);
            assertEquals(nacks, net.left.sentRtcp.stream().flatMap(List::stream).toList());
        }
    }

    @Nested
    @DisplayName("RTCP timing")
    class Timing {
        /// {@return the times, in milliseconds from the call, of the RTCP packets sent while the clock steps by 100 ms
        /// for `millis`}
        private static List<Long> reportTimes(TestNetwork net, RtpSession session, long millis) {
            var start = net.clock.nanos();
            var times = new ArrayList<Long>();
            for (var step = 0; step < millis / 100; step++) {
                net.clock.advanceMillis(100);
                var before = net.left.sentRtcp.size();
                session.tick();
                if (net.left.sentRtcp.size() > before) {
                    times.add((net.clock.nanos() - start) / 1_000_000);
                }
            }
            return times;
        }

        @Test
        @DisplayName("spaces reports by the size of the RTCP it receives as well as its own (RFC 3550 section 6.3.3)")
        void receivedSize() {
            var net = new TestNetwork();
            var session = net.session(net.left, 10).rtcp(RtcpConfig.rfc3550(4_000)).build();
            var blocks = new ArrayList<ReceptionReport>();
            for (var index = 0; index < 31; index++) {
                blocks.add(new ReceptionReport(1000 + index, 0, 0, 0, 0, 0, 0));
            }
            // 64 compounds of about 770 bytes bring the average within 2% of their size
            for (var index = 0; index < 64; index++) {
                injectRtcp(net, new ReceiverReport(500, blocks), SourceDescription.ofCname(500, "remote"));
            }
            net.left.sentRtcp.clear();
            var times = reportTimes(net, session, 240_000);
            assertTrue(times.size() >= 2, "reports sent at " + times);
            // 4 kb/s leaves RTCP 25 bytes a second for the two members: an average near 800 bytes puts at least
            // 26 s between reports, the reporter's own reports (about 120 bytes on average) at most 12.1 s
            assertTrue(times.get(1) - times.get(0) > 20_000, "reports sent at " + times);
        }

        @Test
        @DisplayName("reconsiders an expired report against the members that joined meanwhile (RFC 3550 section 6.3.6)")
        void reconsideration() {
            var net = new TestNetwork();
            var session = net.session(net.left, 10).rtcp(RtcpConfig.rfc3550(64_000)).build();
            var deadline = session.tick();
            for (var ssrc = 1; ssrc <= 50; ssrc++) {
                injectRtp(net, rtp(1000 + ssrc, ssrc));
            }
            net.left.sentRtcp.clear();
            net.clock.advanceMillis((deadline - net.clock.nanos()) / 1_000_000 + 1);
            session.tick();
            // The first report was timed for two members at most 3.1 s out; 51 members need at least 6.7 s
            assertTrue(net.left.sentRtcp.isEmpty(), "sent " + net.left.sentRtcp);
            assertFalse(reportTimes(net, session, 30_000).isEmpty());
        }
    }

    @Nested
    @DisplayName("reduced-size RTCP")
    class ReducedSize {
        @Test
        @DisplayName("leads feedback sent before any compound packet with a report and SDES (RFC 5506 section 4)")
        void sendRtcpFirst() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.left, 10).build();
            net.left.sentRtcp.clear();
            var nack = new Nack(10, 4321, List.of(5));
            session.sendRtcp(nack);
            var first = net.left.sentRtcp.getFirst();
            assertTrue(first.getFirst() instanceof ReceiverReport, "the first RTCP packet sent: " + first);
            assertTrue(first.get(1) instanceof SourceDescription);
            assertEquals(nack, first.getLast());
            session.sendRtcp(nack);
            assertEquals(List.of(nack), net.left.sentRtcp.getLast());
        }

        @Test
        @DisplayName("sends receive-path feedback raised before the first regular report as an early compound packet")
        void feedbackFirst() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.left, 10).build();
            net.left.sentRtcp.clear();
            var nack = new Nack(10, 4321, List.of(5));
            session.sendFeedbackNow(List.of(nack));
            var first = net.left.sentRtcp.getFirst();
            assertTrue(first.getFirst() instanceof ReceiverReport, "the first RTCP packet sent: " + first);
            assertEquals(nack, first.getLast());
            session.sendFeedbackNow(List.of(nack));
            assertEquals(List.of(nack), net.left.sentRtcp.getLast());
        }
    }

    @Nested
    @DisplayName("feedback")
    class Feedback {
        @Test
        @DisplayName("hands RFC 8888 feedback to the observer and drops transport-wide feedback far from what was sent")
        void plausibility() throws Exception {
            var net = new TestNetwork();
            var ccfb = new ArrayList<CongestionControlFeedback>();
            var twcc = new ArrayList<TransportFeedback>();
            var observer = new TransportFeedbackObserver() {
                @Override
                public void onPacketSent(SentPacket packet) {
                }

                @Override
                public void onTransportFeedback(TransportFeedback feedback, long arrivalNanos) {
                    twcc.add(feedback);
                }

                @Override
                public void onRemb(Remb remb, long arrivalNanos) {
                }

                @Override
                public void onReceptionReports(List<ReceptionReport> reports, long rttNanos, long arrivalNanos) {
                }

                @Override
                public void onCongestionControlFeedback(CongestionControlFeedback feedback, long arrivalNanos) {
                    ccfb.add(feedback);
                }
            };
            var arrivals = new ArrayList<PacketArrival>();
            var session = net.session(net.left, 10).extensions(EXTENSIONS).feedbackObserver(observer)
                    .arrivalObserver(arrivals::add).build();
            injectRtp(net, rtp(4321, 77));
            assertEquals(77, arrivals.getFirst().sequence());
            assertTrue(session.roundTripTime().isEmpty());
            var stream = session.createSendStream(video().build());
            for (var i = 0; i < 3; i++) {
                send(stream, List.of(payload(i)), 3000L * i, true, Map.of(), VIDEO);
            }
            injectRtcp(net, new ReceiverReport(20, List.of()), new TransportFeedback(20, 1, 0x100, 0, 0,
                    List.of(TransportFeedback.PacketResult.lost(0x100))));
            injectRtcp(net, new ReceiverReport(20, List.of()), new TransportFeedback(20, 1, 1, 0, 0,
                    List.of(TransportFeedback.PacketResult.received(1, 0))));
            injectRtcp(net, new ReceiverReport(20, List.of()), new CongestionControlFeedback(20, List.of(), 0));
            assertEquals(1, twcc.size());
            assertEquals(1, twcc.getFirst().baseSequence());
            assertEquals(1, session.droppedFeedbackCount());
            assertEquals(1, ccfb.size());
        }
    }

    @Test
    @DisplayName("reports arrivals with their extension values, reading them without a view of each value")
    void arrivalAllocation() throws Exception {
        var plain = receiveAllocation(Observer.NONE, 0);
        var observed = receiveAllocation(Observer.RECORD, 0);
        // The record and its two OptionalInt values; a read-only slice and an Optional per extension came on top
        assertTrue(observed - plain < 120, "an observed arrival allocated " + (observed - plain) + " more bytes");
    }

    @Test
    @DisplayName("reports arrivals to an observer that takes primitives without building a record or optional values")
    void primitiveArrivalAllocation() throws Exception {
        var plain = receiveAllocation(Observer.NONE, 0);
        var observed = receiveAllocation(Observer.PRIMITIVE, 0);
        // The record and its two OptionalInt values are about 80 bytes
        assertTrue(observed - plain < 8, "a primitive arrival allocated " + (observed - plain) + " more bytes");
    }

    @Test
    @DisplayName("gives a primitive observer the values the record carries, absent extensions as the sentinel, and the "
            + "element of the extension it names")
    void primitiveArrivalValues() throws Exception {
        var net = new TestNetwork();
        var records = new ArrayList<PacketArrival>();
        var primitives = new ArrayList<long[]>();
        final class Both implements Consumer<PacketArrival>, PacketArrivalSink {
            @Override
            public void onArrival(long ssrc, int payloadType, int sequence, int sizeBytes, int transportSequence,
                                  int absSendTime, long rtpTimestamp, ByteBuffer buffer, long element,
                                  long arrivalNanos) {
                var offset = (int) (element >>> 32);
                var length = (int) element;
                var first = element == 0 ? -1 : buffer.get(offset) & 0xFF;
                primitives.add(new long[]{ssrc, payloadType, sequence, sizeBytes, transportSequence, absSendTime,
                        rtpTimestamp, length, first, arrivalNanos});
            }

            @Override
            public java.net.URI extensionUri() {
                return com.github.auties00.parley.rtp.extension.HeaderExtensionUris.MID;
            }

            @Override
            public void accept(PacketArrival arrival) {
                throw new AssertionError("the session built an arrival record for a primitive observer");
            }
        }
        net.session(net.left, 10).extensions(EXTENSIONS).arrivalObserver(new Both()).build();
        var plainNet = new TestNetwork();
        plainNet.session(plainNet.left, 10).extensions(EXTENSIONS).arrivalObserver(records::add).build();
        var carrying = RtpPacketWriter.into(ByteBuffer.allocate(256)).payloadType(96).sequence(9).timestamp(3000)
                .ssrc(4321).extension(1, ByteBuffer.wrap(new byte[]{'a', 'b'}))
                .extension(4, ByteBuffer.wrap(new byte[]{0x12, 0x34}))
                .extension(5, ByteBuffer.wrap(new byte[]{1, 2, 3})).payload(ByteBuffer.wrap(new byte[100])).finish();
        var length = carrying.remaining();
        net.left.rtpReceiver.receive(carrying.duplicate(), 1000);
        plainNet.left.rtpReceiver.receive(carrying.duplicate(), 1000);
        var bare = RtpPacketWriter.into(ByteBuffer.allocate(256)).payloadType(96).sequence(10).timestamp(6000)
                .ssrc(4321).payload(ByteBuffer.wrap(new byte[50])).finish();
        var bareLength = bare.remaining();
        net.left.rtpReceiver.receive(bare.duplicate(), 2000);
        plainNet.left.rtpReceiver.receive(bare.duplicate(), 2000);
        assertEquals(2, primitives.size());
        assertArrayEquals(new long[]{4321, 96, 9, length, 0x1234, 0x010203, 3000, 2, 'a', 1000}, primitives.get(0));
        assertArrayEquals(new long[]{4321, 96, 10, bareLength, -1, -1, 6000, 0, -1, 2000}, primitives.get(1));
        assertEquals(List.of(new PacketArrival(4321, 96, 9, length, OptionalInt.of(0x1234),
                OptionalInt.of(0x010203), 3000, 1000), new PacketArrival(4321, 96, 10, bareLength,
                OptionalInt.empty(), OptionalInt.empty(), 6000, 2000)), records);
    }

    @Test
    @DisplayName("finds whether a received packet carries a local SSRC without allocating per send stream")
    void localSsrcLookupAllocation() throws Exception {
        var none = receiveAllocation(Observer.NONE, 0);
        var many = receiveAllocation(Observer.NONE, 100);
        // Listing and boxing the SSRCs of every send stream cost about 80 bytes per stream and packet
        assertTrue(many - none < 16, "100 send streams added " + (many - none) + " bytes per received packet");
    }

    /// The arrival observer a session under measurement is given.
    private enum Observer {
        /// No observer.
        NONE,
        /// An observer given the arrival record.
        RECORD,
        /// An observer that takes arrivals as primitives, as a peer connection's does.
        PRIMITIVE
    }

    /// An observer that takes arrivals as primitives and sums their extension values.
    private static final class PrimitiveObserver implements Consumer<PacketArrival>, PacketArrivalSink {
        private final long[] arrivals;

        private PrimitiveObserver(long[] arrivals) {
            this.arrivals = arrivals;
        }

        @Override
        public void onArrival(long ssrc, int payloadType, int sequence, int sizeBytes, int transportSequence,
                              int absSendTime, long rtpTimestamp, ByteBuffer buffer, long element,
                              long arrivalNanos) {
            arrivals[0] += transportSequence;
            arrivals[1] += absSendTime;
        }

        @Override
        public void accept(PacketArrival arrival) {
            throw new AssertionError("the session built an arrival record for a primitive observer");
        }
    }

    /// {@return the bytes a session with `sendStreams` send streams, each with an RTX stream, allocates per received
    /// packet carrying a transport-wide sequence number and an absolute send time}
    private static long receiveAllocation(Observer observe, int sendStreams) throws Exception {
        var net = new TestNetwork();
        var arrivals = new long[2];
        var builder = net.session(net.left, 10).extensions(EXTENSIONS);
        switch (observe) {
            case NONE -> {
            }
            case RECORD -> builder.arrivalObserver(arrival -> {
                arrivals[0] += arrival.transportSequence().orElseThrow();
                arrivals[1] += arrival.absSendTime().orElseThrow();
            });
            case PRIMITIVE -> builder.arrivalObserver(new PrimitiveObserver(arrivals));
        }
        var session = builder.build();
        for (var index = 0; index < sendStreams; index++) {
            session.createSendStream(SendStreamConfig.builder("s" + index, 0x5000_0000L + 2 * index, 96, 90_000)
                    .rtx(0x5000_0001L + 2 * index, 97).build());
        }
        var count = 20_000;
        var buffer = ByteBuffer.allocate(256);
        var threads = (com.sun.management.ThreadMXBean) java.lang.management.ManagementFactory.getThreadMXBean();
        var measured = 0L;
        for (var index = 0; index < count; index++) {
            var packet = RtpPacketWriter.into(buffer.clear()).payloadType(96).sequence(index & 0xFFFF)
                    .timestamp(index * 3000L).ssrc(4321)
                    .extension(4, ByteBuffer.wrap(new byte[]{(byte) (index >>> 8), (byte) index}))
                    .extension(5, ByteBuffer.wrap(new byte[]{1, 2, 3}))
                    .payload(ByteBuffer.wrap(new byte[100])).finish();
            var before = threads.getCurrentThreadAllocatedBytes();
            net.left.rtpReceiver.receive(packet, net.clock.nanos());
            if (index >= count / 2) {
                measured += threads.getCurrentThreadAllocatedBytes() - before;
            }
        }
        if (observe != Observer.NONE) {
            assertTrue(arrivals[1] == (long) count * 0x010203, "every arrival carried the absolute send time");
        }
        return measured / (count / 2);
    }

    @Nested
    @DisplayName("forwarding")
    class Forwarding {
        static RtpPacket source(long ssrc, int sequence, long timestamp, boolean marker, int value) throws Exception {
            return RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(64)).payloadType(100).sequence(sequence)
                    .timestamp(timestamp).ssrc(ssrc).marker(marker).payload(payload(value)).finish());
        }

        @Test
        @DisplayName("sends forwarded payloads unchanged on its own SSRC, MID and continuous sequence across a switch")
        void forward() throws Exception {
            var pair = new Pair();
            var stream = pair.left.createSendStream(video().build());
            pair.receive(videoReceiver().build());
            var now = pair.net.clock.nanos();
            stream.forward(source(500, 100, 1000, false, 1), 96, Map.of(), true, now);
            stream.forward(source(500, 101, 1000, true, 2), 96, Map.of(), false, now);
            stream.forward(source(500, 103, 4000, true, 3), 96, Map.of(), false, now + 33_000_000);
            stream.forward(source(600, 9000, 77_000, false, 4), 96, Map.of(), false, now + 40_000_000);
            stream.forward(source(500, 104, 7000, true, 5), 96, Map.of(), false, now + 50_000_000);
            stream.forward(source(600, 9001, 80_000, true, 6), 96, Map.of(), true, now + 66_000_000);
            stream.forward(source(500, 105, 10_000, true, 7), 96, Map.of(), false, now + 70_000_000);
            var sent = pair.net.left.sentRtp;
            assertEquals(List.of(1, 2, 3, 5, 6), values(sent));
            for (var packet : sent) {
                assertEquals(VIDEO_SSRC, packet.ssrc());
                assertEquals(96, packet.payloadType());
                assertEquals("v", Mid.parse(packet.extension(1).orElseThrow()).value());
            }
            var sequences = sent.stream().map(RtpPacket::sequence).toList();
            assertEquals((sequences.get(0) + 1) & 0xFFFF, sequences.get(1));
            assertEquals((sequences.get(1) + 2) & 0xFFFF, sequences.get(2), "upstream loss is kept as a gap");
            assertEquals((sequences.get(3) + 1) & 0xFFFF, sequences.get(4), "the switch continues the sequence");
            assertTrue(((sent.get(4).timestamp() - sent.get(3).timestamp()) & 0xFFFFFFFFL) > 0);
            assertEquals(2, stream.droppedPackets());
            var statistics = stream.statistics();
            assertEquals(4, statistics.framesSent());
            assertEquals(2, statistics.keyFramesSent());
            pair.net.deliver();
            assertEquals(List.of(1, 2, 3, 5, 6), values(pair.received));
        }

        @Test
        @DisplayName("starts a forwarded stream at a random RTP timestamp, keeping the source's spacing")
        void forwardRandomTimestamp() throws Exception {
            var pair = new Pair();
            var stream = pair.left.createSendStream(video().build());
            var now = pair.net.clock.nanos();
            stream.forward(source(500, 100, 1000, true, 1), 96, Map.of(), true, now);
            stream.forward(source(500, 101, 4000, true, 2), 96, Map.of(), false, now + 33_000_000);
            var sent = pair.net.left.sentRtp;
            assertEquals(2, sent.size());
            assertEquals(3000, (sent.get(1).timestamp() - sent.get(0).timestamp()) & 0xFFFFFFFFL);
            // The test network seeds the session's random source, so the base is fixed per run but not 0; a fixed
            // base would put the first forwarded packet at exactly 0 (the chance of a random 0 is 2^-32)
            assertNotEquals(0L, sent.get(0).timestamp());
        }

        @Test
        @DisplayName("serves NACKs of forwarded packets from its history as RTX")
        void forwardedNack() throws Exception {
            var pair = new Pair();
            var stream = pair.left.createSendStream(video().rtx(2222, 97).feedback(Set.of(FeedbackMechanism.NACK))
                    .build());
            pair.receive(videoReceiver().rtxPayloadType(97, 96).feedback(Set.of(FeedbackMechanism.NACK)).build());
            pair.net.left.dropRtp = packet -> packet.ssrc() == VIDEO_SSRC && valueOf(packet) == 2;
            var now = pair.net.clock.nanos();
            for (var i = 1; i <= 4; i++) {
                stream.forward(source(500, 100 + i, 1000L * i, true, i), 96, Map.of(), i == 1, now);
                pair.net.deliver();
            }
            assertEquals(new TreeSet<>(List.of(1, 2, 3, 4)), new TreeSet<>(values(pair.received)));
            assertEquals(1, stream.statistics().retransmittedPacketsSent());
        }

        /// Forwards `frames` frames of four packets each, upstream sequence numbers from 1000 with a gap after the
        /// second frame, and returns the receiver.
        static RtpReceiveStream forwardFrames(Pair pair, RtpSendStream stream, ReceiveStreamConfig receiver,
                                              int frames) throws Exception {
            var rx = pair.receive(receiver);
            var now = pair.net.clock.nanos();
            var upstream = 1000;
            for (var frame = 0; frame < frames; frame++) {
                for (var i = 0; i < 4; i++) {
                    var value = frame * 4 + i;
                    stream.forward(source(500, upstream++, 3000L * frame, i == 3, value), 96, Map.of(),
                            frame == 0 && i == 0, now);
                }
                if (frame == 1) {
                    upstream++;
                }
                pair.net.deliver();
                pair.net.clock.advanceMillis(33);
                now = pair.net.clock.nanos();
            }
            return rx;
        }

        /// {@return the media and ULPFEC sequence numbers the stream sent, checking none repeats}
        static List<Integer> distinctSequences(List<RtpPacket> sent, long ssrc) {
            var sequences = sent.stream().filter(packet -> packet.ssrc() == ssrc).map(RtpPacket::sequence).toList();
            assertEquals(sequences.size(), new TreeSet<>(sequences).size(), "a sequence number was reused");
            return sequences;
        }

        @Test
        @DisplayName("protects forwarded video with ULPFEC in RED, recovering a dropped forwarded packet")
        void forwardedUlpfec() throws Exception {
            var pair = new Pair();
            var stream = pair.left.createSendStream(video().fec(new FecConfig.Ulpfec(100, 101, 50)).build());
            pair.net.left.dropRtp = packet -> packet.payloadType() == 100 && packet.payload().get(0) == 96
                    && packet.payload().get(1) == 6;
            var rx = forwardFrames(pair, stream, videoReceiver().fec(new FecConfig.Ulpfec(100, 101, 0)).build(), 3);
            assertEquals(12, new TreeSet<>(values(pair.received)).size());
            assertTrue(rx.statistics().packetsRecovered() >= 1);
            assertEquals(6, stream.statistics().fecPacketsSent());
            distinctSequences(pair.net.left.sentRtp, VIDEO_SSRC);
            assertTrue(pair.received.stream().allMatch(packet -> packet.payloadType() == 96));
        }

        @Test
        @DisplayName("protects forwarded video with FlexFEC, recovering a dropped forwarded packet")
        void forwardedFlexfec() throws Exception {
            var pair = new Pair();
            var stream = pair.left.createSendStream(video().fec(new FecConfig.Flexfec(98, 3333, false, 50)).build());
            pair.net.left.dropRtp = packet -> packet.ssrc() == VIDEO_SSRC && valueOf(packet) % 4 == 1;
            var rx = forwardFrames(pair, stream, videoReceiver().fec(new FecConfig.Flexfec(98, 3333, false, 0))
                    .build(), 3);
            assertEquals(12, new TreeSet<>(values(pair.received)).size());
            assertEquals(3, rx.statistics().packetsRecovered());
            assertTrue(stream.statistics().fecPacketsSent() > 0);
        }

        @Test
        @DisplayName("gives ULPFEC packets fresh sequence numbers and a late forwarded packet the number of its gap")
        void forwardedUlpfecReordering() throws Exception {
            var pair = new Pair();
            var stream = pair.left.createSendStream(video().fec(new FecConfig.Ulpfec(100, 101, 100)).build());
            pair.receive(videoReceiver().fec(new FecConfig.Ulpfec(100, 101, 0)).build());
            var now = pair.net.clock.nanos();
            stream.forward(source(500, 10, 0, false, 0), 96, Map.of(), true, now);
            stream.forward(source(500, 12, 0, true, 2), 96, Map.of(), false, now);
            stream.forward(source(500, 13, 3000, true, 3), 96, Map.of(), false, now);
            stream.forward(source(500, 11, 0, false, 1), 96, Map.of(), false, now);
            pair.net.deliver();
            var sent = pair.net.left.sentRtp;
            var sequences = distinctSequences(sent, VIDEO_SSRC);
            var media = sent.stream().filter(packet -> packet.payload().get(0) == 96).toList();
            var first = media.getFirst().sequence();
            assertEquals(List.of(0, 2, 3, 1), media.stream().map(packet -> packet.payload().get(1) & 0xFF).toList());
            assertEquals(List.of(0, 2, 5, 1), media.stream().map(packet -> (packet.sequence() - first) & 0xFFFF)
                    .toList(), "the repair packets of the first frame took 3 and 4, the late packet its own gap");
            assertEquals(7, sequences.size());
            assertEquals(new TreeSet<>(List.of(0, 1, 2, 3)), new TreeSet<>(values(pair.received)));
        }

        @Test
        @DisplayName("wraps forwarded Opus in RED with the configured distance, recovering a dropped packet")
        void forwardedRed() throws Exception {
            var pair = new Pair();
            var stream = pair.left.createSendStream(SendStreamConfig.builder("v", 7, 111, 48_000)
                    .extensions(EXTENSIONS).red(new RedConfig(63, 2)).build());
            var rx = pair.receive(ReceiveStreamConfig.builder(111, 48_000).mid("v").redPayloadType(63)
                    .extensions(EXTENSIONS).build());
            var count = new int[1];
            pair.net.left.dropRtp = packet -> ++count[0] == 4;
            var now = pair.net.clock.nanos();
            for (var i = 0; i < 8; i++) {
                stream.forward(RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(64)).payloadType(109)
                        .sequence(4000 + i).timestamp(500_000 + 960L * i).ssrc(900).payload(payload(i)).finish()),
                        111, Map.of(), i == 0, now);
                pair.net.deliver();
            }
            var sent = pair.net.left.sentRtp;
            assertTrue(sent.stream().allMatch(packet -> packet.payloadType() == 63));
            for (var index = 0; index < sent.size(); index++) {
                var blocks = com.github.auties00.parley.rtp.fec.Red.decode(sent.get(index).payload(),
                        sent.get(index).timestamp());
                assertEquals(Math.min(index, 2) + 1, blocks.size(), "packet " + index);
            }
            assertEquals(List.of(0, 1, 2, 3, 4, 5, 6, 7), values(pair.received));
            assertEquals(1, rx.statistics().packetsRecovered());
        }

        @Test
        @DisplayName("sends a forwarded packet already in RED as it is")
        void forwardedAlreadyRed() throws Exception {
            var pair = new Pair();
            var stream = pair.left.createSendStream(SendStreamConfig.builder("v", 7, 111, 48_000)
                    .extensions(EXTENSIONS).red(new RedConfig(63, 2)).build());
            var red = com.github.auties00.parley.rtp.fec.Red.encode(List.of(), 111, payload(5));
            stream.forward(RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(64)).payloadType(63).sequence(1)
                    .timestamp(960).ssrc(900).payload(red).finish()), 63, Map.of(), true, pair.net.clock.nanos());
            var sent = pair.net.left.sentRtp.getFirst();
            assertEquals(63, sent.payloadType());
            assertEquals(red, sent.payload());
        }
    }

    @Nested
    @DisplayName("statistics")
    class Statistics {
        @Test
        @DisplayName("counts frames, key frames, the picture size, the frame rate and the pacer queue time per SSRC")
        void sendStatistics() throws Exception {
            var net = new TestNetwork();
            var queued = new ArrayList<Map.Entry<ByteBuffer, OutgoingPacketScheduler.PacketSink>>();
            OutgoingPacketScheduler scheduler = (packet, priority, ssrc, sink) -> queued.add(Map.entry(packet, sink));
            var session = net.session(net.left, 10).scheduler(scheduler).build();
            var stream = session.createSendStream(video().build());
            for (var frame = 0; frame < 40; frame++) {
                var info = frame == 0 ? RtpSendStream.FrameInfo.ofKeyFrame(640, 360) : RtpSendStream.FrameInfo.DELTA;
                stream.send(List.of(PacketizedPayload.of(payload(frame), true)), 3000L * frame,
                        VIDEO, info);
                net.clock.advanceMillis(5);
                for (var entry : queued) {
                    entry.getValue().send(entry.getKey());
                }
                queued.clear();
                net.clock.advanceMillis(28);
            }
            var statistics = stream.statistics();
            assertEquals(40, statistics.framesSent());
            assertEquals(1, statistics.keyFramesSent());
            assertEquals(OptionalInt.of(640), statistics.frameWidth());
            assertEquals(OptionalInt.of(360), statistics.frameHeight());
            assertEquals(30, statistics.framesPerSecond().orElseThrow(), 1.5);
            assertEquals(Duration.ofMillis(200), statistics.totalPacketSendDelay());
        }

        @Test
        @DisplayName("counts the frames whose size differs from the last size given")
        void frameSizeChanges() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.left, 10).build();
            var stream = session.createSendStream(video().build());
            var sizes = new int[][]{{640, 360}, {0, 0}, {640, 360}, {320, 180}, {0, 0}, {320, 180}, {640, 360}};
            for (var frame = 0; frame < sizes.length; frame++) {
                var info = sizes[frame][0] == 0 ? RtpSendStream.FrameInfo.DELTA
                        : RtpSendStream.FrameInfo.ofKeyFrame(sizes[frame][0], sizes[frame][1]);
                stream.send(List.of(PacketizedPayload.of(payload(frame), true)), 3000L * frame, VIDEO, info);
            }
            assertEquals(2, stream.frameSizeChanges(), "640x360 -> 320x180 -> 640x360");
            assertEquals(2, stream.statistics().frameSizeChanges());
        }

        @Test
        @DisplayName("counts huge frames and sums the encoder's targets, encode times and quantizers")
        void encoderStatistics() throws Exception {
            var pair = new Pair();
            var stream = pair.left.createSendStream(video().build());
            var sizes = new int[]{100, 100, 100, 249, 344, 100, 2000};
            for (var frame = 0; frame < sizes.length; frame++) {
                var info = RtpSendStream.FrameInfo.DELTA.withEncodedBytesTarget(120)
                        .withEncodeTime(Duration.ofMillis(3));
                if (frame % 2 == 0) {
                    info = info.withQp(20 + frame);
                }
                stream.send(List.of(new PacketizedPayload(ByteBuffer.wrap(new byte[sizes[frame]]), true,
                        Map.of())), 3000L * frame, VIDEO, info);
            }
            var statistics = stream.statistics();
            assertEquals(2, statistics.hugeFramesSent(), "249 is under 2.5 times the average 100, 344 over 2.5 times 137.25, and 2000");
            assertEquals(120L * sizes.length, statistics.totalEncodedBytesTarget());
            assertEquals(Duration.ofMillis(3L * sizes.length), statistics.totalEncodeTime());
            assertEquals(20 + 22 + 24 + 26, statistics.qpSum().orElseThrow());
            var plain = pair.left.createSendStream(SendStreamConfig.builder("a", 5555, 111, 48_000)
                    .extensions(EXTENSIONS).build());
            plain.send(List.of(PacketizedPayload.of(payload(1), true)), 0, VIDEO);
            assertTrue(plain.statistics().qpSum().isEmpty());
            assertEquals(0, plain.statistics().totalEncodedBytesTarget());
            assertThrows(IllegalArgumentException.class, () -> RtpSendStream.FrameInfo.DELTA.withQp(-1));
            assertThrows(IllegalArgumentException.class, () -> RtpSendStream.FrameInfo.DELTA.withEncodedBytesTarget(0));
            assertThrows(IllegalArgumentException.class,
                    () -> RtpSendStream.FrameInfo.DELTA.withEncodeTime(Duration.ofMillis(-1)));
        }

        @Test
        @DisplayName("reports the FlexFEC SSRC and the FEC bytes received")
        void fecStatistics() throws Exception {
            var pair = new Pair();
            var stream = pair.left.createSendStream(video().fec(new FecConfig.Flexfec(98, 3333, false, 50)).build());
            var rx = pair.receive(videoReceiver().fec(new FecConfig.Flexfec(98, 3333, false, 0)).build());
            send(stream, List.of(payload(1), payload(2)), 0, true, Map.of(), VIDEO);
            pair.net.deliver();
            var statistics = rx.statistics();
            assertEquals(3333, statistics.fecSsrc().orElseThrow());
            assertTrue(statistics.fecBytesReceived() > 0);
            assertTrue(statistics.fecPacketsReceived() > 0);
        }
    }

    @Nested
    @DisplayName("FlexFEC schemes")
    class FlexfecSchemes {
        void run(FecConfig.FlexfecScheme scheme, java.util.function.IntPredicate lost, int frames, int perFrame)
                throws Exception {
            var pair = new Pair();
            var stream = pair.left.createSendStream(video().fec(new FecConfig.Flexfec(98, 3333, false, 100, scheme))
                    .build());
            var rx = pair.receive(videoReceiver().fec(new FecConfig.Flexfec(98, 3333, false, 0)).build());
            pair.net.left.dropRtp = packet -> packet.ssrc() == VIDEO_SSRC && lost.test(valueOf(packet));
            for (var frame = 0; frame < frames; frame++) {
                var payloads = new ArrayList<ByteBuffer>();
                for (var i = 0; i < perFrame; i++) {
                    payloads.add(payload(frame * perFrame + i));
                }
                send(stream, payloads, 3000L * frame, true, Map.of(), VIDEO);
                pair.net.deliver();
            }
            assertEquals(frames * perFrame, new TreeSet<>(values(pair.received)).size());
            assertTrue(rx.statistics().packetsRecovered() > 0);
        }

        @Test
        @DisplayName("recovers one loss per row with 1-D row FEC (F=1, D=0)")
        void rows() throws Exception {
            run(new FecConfig.FlexfecScheme.RowColumn(4, 0, true), value -> value % 4 == 2, 3, 4);
        }

        @Test
        @DisplayName("recovers a burst inside one row with 2-D row and column FEC")
        void columns() throws Exception {
            run(new FecConfig.FlexfecScheme.RowColumn(4, 3, true), value -> value == 5 || value == 6, 3, 4);
        }

        @Test
        @DisplayName("recovers lost packets from FlexFEC retransmissions (R=1)")
        void retransmission() throws Exception {
            run(new FecConfig.FlexfecScheme.Retransmission(), value -> value % 2 == 0, 3, 4);
        }

        @Test
        @DisplayName("refuses schemes other than masks for flexfec-03")
        void draft03() {
            assertThrows(IllegalArgumentException.class, () -> new FecConfig.Flexfec(98, 3333, true, 50,
                    new FecConfig.FlexfecScheme.Retransmission()));
            assertThrows(IllegalArgumentException.class, () -> new FecConfig.FlexfecScheme.RowColumn(4, 1, true));
            assertFalse(new FecConfig.Flexfec(98, 3333, false, 50).scheme()
                    instanceof FecConfig.FlexfecScheme.RowColumn);
        }
    }
}
