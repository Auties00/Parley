package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.rtcp.CustomRtcp;
import com.github.auties00.parley.rtp.rtcp.ReceiverReport;
import com.github.auties00.parley.rtp.rtcp.RtcpCodecRegistry;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import com.github.auties00.parley.rtp.rtcp.SenderReport;
import com.github.auties00.parley.rtp.rtcp.SourceDescription;
import com.github.auties00.parley.rtp.rtcp.UnknownRtcp;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.AUDIO;
import static com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.VIDEO;
import static com.github.auties00.parley.rtp.session.RtpSessionMembershipTest.injectRtp;
import static com.github.auties00.parley.rtp.session.RtpSessionMembershipTest.rtp;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.VIDEO_SSRC;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.send;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.video;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers [RtcpReportContributor] end to end through [RtpSession] over [TestNetwork]: packets appended to the
/// regular compound packet or sent standalone, every Nth report, decoded by the peer session's registry, and the
/// contributors that break their contract skipped without stopping the reports.
@DisplayName("RTCP report contributors")
class RtcpReportContributorTest {
    private static final int HINT = RtcpCodecRegistry.identifier("HINT");
    private static final RtcpConfig EVERY_SECOND =
            RtcpConfig.webrtc().withIntervalPolicy(RtcpIntervalPolicy.fixed(Duration.ofSeconds(1)));

    /// Application-layer feedback carrying the report count it was written at.
    record Hint(long senderSsrc, int report) implements CustomRtcp {
        @Override
        public int encodedLength() {
            return 20;
        }

        @Override
        public int writeTo(ByteBuffer destination) {
            destination.putInt(0x8F << 24 | PAYLOAD_FEEDBACK << 16 | 4).putInt((int) senderSsrc).putInt(0)
                    .putInt(HINT).putInt(report);
            return 20;
        }
    }

    /// Contributes `packets` hints every `period` reports, recording the report counts it was asked at and the
    /// sender SSRCs it was told.
    static final class Hints implements RtcpReportContributor {
        final List<Long> asked = new ArrayList<>();
        final List<Long> senders = new ArrayList<>();
        private final int period;
        private final int packets;
        private final Placement placement;
        private long current;

        Hints(int period, int packets, Placement placement) {
            this.period = period;
            this.packets = packets;
            this.placement = placement;
        }

        @Override
        public Placement placement() {
            return placement;
        }

        @Override
        public int encodedLength(long nowNanos, long reportCount) {
            asked.add(reportCount);
            current = reportCount;
            return reportCount % period == period - 1 ? 20 * packets : 0;
        }

        @Override
        public void writeTo(ByteBuffer buffer, int offset, long senderSsrc) {
            senders.add(senderSsrc);
            for (var index = 0; index < packets; index++) {
                new Hint(senderSsrc, (int) current * 10 + index)
                        .writeTo(buffer.duplicate().position(offset + 20 * index));
            }
        }
    }

    private static void ticks(TestNetwork net, RtpSession session, int count) {
        for (var tick = 0; tick < count; tick++) {
            net.clock.advanceMillis(1_000);
            session.tick();
        }
    }

    private static List<List<RtcpPacket>> reportsOf(TestNetwork.Endpoint endpoint) {
        return endpoint.sentRtcp.stream().filter(compound -> compound.getFirst() instanceof ReceiverReport
                || compound.getFirst() instanceof SenderReport).toList();
    }

    @Test
    @DisplayName("appends its packets to every Nth regular compound packet, after the source description")
    void compound() {
        var net = new TestNetwork();
        var hints = new Hints(2, 1, RtcpReportContributor.Placement.COMPOUND);
        var session = net.session(net.left, 10).rtcp(EVERY_SECOND).reportContributor(hints).build();
        ticks(net, session, 4);
        assertEquals(List.of(0L, 1L, 2L, 3L), hints.asked);
        var reports = reportsOf(net.left);
        assertEquals(4, reports.size());
        assertEquals(4, net.left.sentRtcp.size(), "nothing leaves beside the reports");
        for (var index = 0; index < 4; index++) {
            var compound = reports.get(index);
            var hinted = compound.stream().filter(UnknownRtcp.class::isInstance).toList();
            assertEquals(index % 2 == 1 ? 1 : 0, hinted.size(), "report " + index + ": " + compound);
            if (!hinted.isEmpty()) {
                assertInstanceOf(SourceDescription.class, compound.get(1));
                assertEquals(index * 10, ((UnknownRtcp) hinted.getFirst()).body().getInt(12));
            }
        }
        session.close();
    }

    @Test
    @DisplayName("sends standalone packets after the report, each in a datagram of its own without a report")
    void standalone() {
        var net = new TestNetwork();
        var hints = new Hints(1, 3, RtcpReportContributor.Placement.STANDALONE);
        var session = net.session(net.left, 10).rtcp(EVERY_SECOND).reportContributor(hints).build();
        ticks(net, session, 1);
        var sent = net.left.sentRtcp;
        assertEquals(4, sent.size());
        assertInstanceOf(ReceiverReport.class, sent.getFirst().getFirst());
        assertTrue(sent.getFirst().stream().noneMatch(UnknownRtcp.class::isInstance));
        for (var index = 1; index < 4; index++) {
            assertEquals(1, sent.get(index).size());
            var hint = assertInstanceOf(UnknownRtcp.class, sent.get(index).getFirst());
            assertEquals(index - 1, hint.body().getInt(12));
        }
        session.close();
    }

    @Test
    @DisplayName("reaches the peer session, which decodes the contribution through its registry")
    void decodedByPeer() {
        var net = new TestNetwork();
        var received = new ArrayList<RtcpPacket>();
        var registry = RtcpCodecRegistry.builder()
                .decoder(RtcpPacket.PAYLOAD_FEEDBACK, 15, HINT, (packet, offset, length) ->
                        new Hint(packet.getInt(offset + 4) & 0xFFFFFFFFL, packet.getInt(offset + 16)))
                .build();
        var session = net.session(net.left, 10).rtcp(EVERY_SECOND)
                .reportContributor(new Hints(1, 1, RtcpReportContributor.Placement.COMPOUND))
                .reportContributor(new Hints(1, 1, RtcpReportContributor.Placement.STANDALONE)).build();
        var peer = net.session(net.right, 20).rtcpCodecs(registry).rtcpListener(received::add).build();
        ticks(net, session, 1);
        net.deliver();
        assertEquals(List.of(new Hint(10, 0), new Hint(10, 0)), received);
        session.close();
        peer.close();
    }

    @Test
    @DisplayName("skips a contributor that reserves an invalid length or throws, and keeps reporting")
    void invalidLength() {
        var net = new TestNetwork();
        var throwing = new RtcpReportContributor() {
            @Override
            public int encodedLength(long nowNanos, long reportCount) {
                throw new IllegalStateException("no state");
            }

            @Override
            public void writeTo(ByteBuffer buffer, int offset, long senderSsrc) {
                throw new AssertionError("asked to write after failing");
            }
        };
        var unaligned = new RtcpReportContributor() {
            @Override
            public int encodedLength(long nowNanos, long reportCount) {
                return 6;
            }

            @Override
            public void writeTo(ByteBuffer buffer, int offset, long senderSsrc) {
                throw new AssertionError("asked to write an invalid length");
            }
        };
        var hints = new Hints(1, 1, RtcpReportContributor.Placement.COMPOUND);
        var session = net.session(net.left, 10).rtcp(EVERY_SECOND).reportContributor(throwing)
                .reportContributor(unaligned).reportContributor(hints).build();
        ticks(net, session, 2);
        var reports = reportsOf(net.left);
        assertEquals(2, reports.size());
        for (var compound : reports) {
            assertEquals(1, compound.stream().filter(UnknownRtcp.class::isInstance).count());
        }
        session.close();
    }

    @Test
    @DisplayName("sends the report without the packets a contributor wrote malformed, and asks it again next time")
    void malformedWrite() {
        var net = new TestNetwork();
        var broken = new RtcpReportContributor() {
            @Override
            public int encodedLength(long nowNanos, long reportCount) {
                return reportCount == 0 ? 8 : 0;
            }

            @Override
            public void writeTo(ByteBuffer buffer, int offset, long senderSsrc) {
                // Version 0 and a length field naming 12 bytes for 8 reserved
                buffer.putInt(offset, 0x00CE0002);
                buffer.putInt(offset + 4, 0);
            }
        };
        var session = net.session(net.left, 10).rtcp(EVERY_SECOND).reportContributor(broken).build();
        ticks(net, session, 2);
        var reports = reportsOf(net.left);
        assertEquals(2, reports.size());
        assertInstanceOf(ReceiverReport.class, reports.getFirst().getFirst());
        assertInstanceOf(SourceDescription.class, reports.getFirst().get(1));
        assertTrue(reports.getFirst().stream().noneMatch(UnknownRtcp.class::isInstance), "" + reports.getFirst());
        session.close();
    }

    /// Throws from every write.
    static class Throwing implements RtcpReportContributor {
        private final Placement placement;
        int writes;

        Throwing(Placement placement) {
            this.placement = placement;
        }

        @Override
        public Placement placement() {
            return placement;
        }

        @Override
        public int encodedLength(long nowNanos, long reportCount) {
            return 8;
        }

        @Override
        public void writeTo(ByteBuffer buffer, int offset, long senderSsrc) {
            writes++;
            throw new IllegalStateException("broken contributor");
        }
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(RtcpReportContributor.Placement.class)
    @DisplayName("costs a failing contributor only its own packets: every source's report and the other contributors' "
            + "packets leave in the same tick")
    void failureIsolated(RtcpReportContributor.Placement placement) throws Exception {
        var net = new TestNetwork();
        var throwing = new Throwing(placement);
        var compound = new Hints(1, 1, RtcpReportContributor.Placement.COMPOUND);
        var standalone = new Hints(1, 1, RtcpReportContributor.Placement.STANDALONE);
        var session = net.session(net.left, 10).rtcp(EVERY_SECOND.withCompoundPolicy(RtcpCompoundPolicy.perSource()))
                .reportContributor(throwing).reportContributor(compound).reportContributor(standalone).build();
        var video = session.createSendStream(video().build());
        var audio = session.createSendStream(SendStreamConfig.builder("a", 3333, 111, 48_000).build());
        net.clock.advanceMillis(1_000);
        send(video, List.of(ByteBuffer.allocate(100)), 3000, true, Map.of(), VIDEO);
        send(audio, List.of(ByteBuffer.allocate(50)), 960, true, Map.of(), AUDIO);
        session.tick();
        assertEquals(1, throwing.writes);
        var sent = net.left.sentRtcp;
        var senders = sent.stream().filter(datagram -> datagram.getFirst() instanceof SenderReport)
                .map(datagram -> ((SenderReport) datagram.getFirst()).ssrc()).toList();
        assertEquals(List.of(VIDEO_SSRC, 3333L), senders, "both sources report: " + sent);
        var hints = sent.stream().flatMap(List::stream).filter(UnknownRtcp.class::isInstance).count();
        assertEquals(2, hints, "the other contributors' packets: " + sent);
        session.close();
    }

    @Test
    @DisplayName("writes every other contributor once per report when one in the middle of the datagram fails")
    void writtenOncePerReport() {
        var net = new TestNetwork();
        var before = new Hints(1, 1, RtcpReportContributor.Placement.COMPOUND);
        var throwing = new Throwing(RtcpReportContributor.Placement.COMPOUND);
        var after = new Hints(1, 1, RtcpReportContributor.Placement.COMPOUND);
        var session = net.session(net.left, 10).rtcp(EVERY_SECOND).reportContributor(before)
                .reportContributor(throwing).reportContributor(after).build();
        ticks(net, session, 3);
        // Hints records the sender SSRC of every write
        assertEquals(3, before.senders.size(), "writes of the contributor before the failing one");
        assertEquals(3, after.senders.size(), "writes of the contributor after the failing one");
        assertEquals(3, throwing.writes);
        var reports = reportsOf(net.left);
        assertEquals(3, reports.size());
        for (var index = 0; index < 3; index++) {
            var hints = reports.get(index).stream().filter(UnknownRtcp.class::isInstance)
                    .map(hint -> ((UnknownRtcp) hint).body().getInt(12)).toList();
            assertEquals(List.of(index * 10, index * 10), hints, "report " + index + ": " + reports.get(index));
        }
        session.close();
    }

    /// An interval policy of one second that records the average RTCP packet size of every call.
    private static final class RecordingPolicy implements RtcpIntervalPolicy {
        final List<Double> averages = new ArrayList<>();

        @Override
        public long intervalNanos(RtcpIntervalContext context) {
            averages.add(context.averagePacketSize());
            return 1_000_000_000L;
        }

        @Override
        public boolean reconsiders() {
            return false;
        }
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(RtcpReportContributor.Placement.class)
    @DisplayName("counts only the bytes that left in the average RTCP size, not those of a contributor that failed")
    void unsentNotAveraged(RtcpReportContributor.Placement placement) {
        var failing = new RecordingPolicy();
        var reference = new RecordingPolicy();
        var failingNet = new TestNetwork();
        var referenceNet = new TestNetwork();
        var broken = new Throwing(placement) {
            @Override
            public int encodedLength(long nowNanos, long reportCount) {
                return reportCount == 0 ? 8 : 0;
            }
        };
        var failingSession = failingNet.session(failingNet.left, 10)
                .rtcp(RtcpConfig.webrtc().withIntervalPolicy(failing)).reportContributor(broken).build();
        var referenceSession = referenceNet.session(referenceNet.left, 10)
                .rtcp(RtcpConfig.webrtc().withIntervalPolicy(reference)).build();
        ticks(failingNet, failingSession, 2);
        ticks(referenceNet, referenceSession, 2);
        assertEquals(1, broken.writes);
        assertEquals(referenceNet.left.sentRtcp, failingNet.left.sentRtcp, "the same datagrams leave");
        assertEquals(reference.averages.size(), failing.averages.size());
        assertEquals(reference.averages.getLast(), failing.averages.getLast(), 1e-9,
                "averages " + failing.averages + " against " + reference.averages);
        failingSession.close();
        referenceSession.close();
    }

    @Test
    @DisplayName("tells the contributor the SSRC the report is sent from, after the session renumbers it too")
    void senderSsrc() throws Exception {
        var net = new TestNetwork();
        var hints = new Hints(1, 1, RtcpReportContributor.Placement.COMPOUND);
        var session = net.session(net.left, 10).rtcp(EVERY_SECOND).reportContributor(hints).build();
        var video = session.createSendStream(video().build());
        net.clock.advanceMillis(1_000);
        send(video, List.of(ByteBuffer.allocate(100)), 3000, true, Map.of(), VIDEO);
        session.tick();
        // A remote packet on the stream's SSRC makes the session move it
        injectRtp(net, rtp(VIDEO_SSRC, 1));
        var renumbered = video.config().ssrc();
        assertNotEquals(VIDEO_SSRC, renumbered);
        net.clock.advanceMillis(1_000);
        send(video, List.of(ByteBuffer.allocate(100)), 6000, true, Map.of(), VIDEO);
        session.tick();
        assertEquals(List.of(VIDEO_SSRC, renumbered), hints.senders);
        var last = reportsOf(net.left).getLast();
        var hint = (UnknownRtcp) last.stream().filter(UnknownRtcp.class::isInstance).findFirst().orElseThrow();
        assertEquals(renumbered, ((SenderReport) last.getFirst()).ssrc());
        // The body starts after the common header, with the sender SSRC
        assertEquals(renumbered, hint.body().getInt(0) & 0xFFFFFFFFL);
        session.close();
    }
}
