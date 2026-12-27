package com.github.auties00.parley.rtp;

import com.github.auties00.parley.harness.literals.LiteralChecks;
import com.github.auties00.parley.harness.literals.Probes;
import com.github.auties00.parley.payload.TelephoneEvent;
import com.github.auties00.parley.rtp.fec.Red;
import com.github.auties00.parley.rtp.rtcp.App;
import com.github.auties00.parley.rtp.rtcp.Bye;
import com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback;
import com.github.auties00.parley.rtp.rtcp.ExtendedReport;
import com.github.auties00.parley.rtp.rtcp.FullIntraRequest;
import com.github.auties00.parley.rtp.rtcp.Nack;
import com.github.auties00.parley.rtp.rtcp.PictureLossIndication;
import com.github.auties00.parley.rtp.rtcp.ReceiverReport;
import com.github.auties00.parley.rtp.rtcp.Remb;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import com.github.auties00.parley.rtp.rtcp.SenderReport;
import com.github.auties00.parley.rtp.rtcp.SourceDescription;
import com.github.auties00.parley.rtp.rtcp.TransportFeedback;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicNode;
import org.junit.jupiter.api.TestFactory;

import java.nio.ByteBuffer;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.stream.Stream;

/// The literals of RFC 3550, RFC 3611, RFC 4585, RFC 5104, RFC 8285, RFC 8888, RFC 2198, RFC 4733 and the REMB and
/// transport-wide feedback drafts an RTP or RTCP packet must carry.
///
/// Every value is read from the first bytes of what the writers encode, at the offsets those documents give: the
/// version in the top two bits, the RTCP packet type in the second byte and the feedback message type in the low
/// five bits of the first.
@DisplayName("RTP and RTCP literals")
class RtpLiteralsTest {
    @TestFactory
    Stream<DynamicNode> literals() {
        var probes = Probes.of()
                .value("rtp.version", () -> (rtp(false, false).get(0) & 0xFF) >>> 6)
                .value("rtp.fixed-header.length", () -> rtp(false, false).remaining())
                .value("rtp.ext.one-byte-profile", () -> rtp(true, false).getShort(12) & 0xFFFF)
                .value("rtp.ext.two-byte-profile", () -> (rtp(true, true).getShort(12) & 0xFFFF) >>> 4)
                .value("ntp.unix-epoch-offset", () -> NtpTime.fromInstant(Instant.EPOCH) >>> 32)
                .value("ntp.unix-epoch-offset.calendar", () -> java.time.Duration.between(
                        LocalDate.of(1900, 1, 1).atStartOfDay(ZoneOffset.UTC), Instant.EPOCH.atOffset(ZoneOffset.UTC)).toSeconds())
                .value("rtcp.pt.sr", () -> type(new SenderReport(1, 0, 0, 0, 0, List.of())))
                .value("rtcp.pt.rr", () -> type(new ReceiverReport(1, List.of())))
                .value("rtcp.pt.sdes", () -> type(new SourceDescription(List.of(new SourceDescription.Chunk(1,
                        List.of(new SourceDescription.Item(SourceDescription.Item.CNAME, "a")))))))
                .value("rtcp.pt.bye", () -> type(new Bye(List.of(1L), Optional.empty())))
                .value("rtcp.pt.app", () -> type(new App(0, 1, "test", ByteBuffer.allocate(0))))
                .value("rtcp.pt.nack", () -> type(new Nack(1, 2, List.of(7))))
                .value("rtcp.pt.pli", () -> type(new PictureLossIndication(1, 2, ByteBuffer.allocate(0))))
                .value("rtcp.pt.xr", () -> type(new ExtendedReport(1, List.of(new ExtendedReport.ReceiverReferenceTime(0)))))
                .value("rtcp.fmt.nack", () -> format(new Nack(1, 2, List.of(7))))
                .value("rtcp.fmt.pli", () -> format(new PictureLossIndication(1, 2, ByteBuffer.allocate(0))))
                .value("rtcp.fmt.fir", () -> format(new FullIntraRequest(1, List.of(new FullIntraRequest.Entry(2, 0)))))
                .value("rtcp.pt.fir", () -> type(new FullIntraRequest(1, List.of(new FullIntraRequest.Entry(2, 0)))))
                .value("rtcp.fmt.remb", () -> format(new Remb(1, 100_000, List.of(2L))))
                .value("rtcp.pt.remb", () -> type(new Remb(1, 100_000, List.of(2L))))
                .value("rtcp.fmt.transport-cc", () -> format(transportFeedback()))
                .value("rtcp.pt.transport-cc", () -> type(transportFeedback()))
                .value("rtcp.fmt.ccfb", () -> format(new CongestionControlFeedback(1, List.of(), 0)))
                .value("rtcp.pt.ccfb", () -> type(new CongestionControlFeedback(1, List.of(), 0)))
                .value("rtcp.version", RtpLiteralsTest::rtcpVersions)
                .value("rtcp.sdes.cname", () -> {
                    var encoded = encode(new SourceDescription(List.of(new SourceDescription.Chunk(1,
                            List.of(new SourceDescription.Item(SourceDescription.Item.CNAME, "a"))))));
                    return encoded.get(8) & 0xFF;
                })
                .value("rtcp.xr.rrt-block", () -> encode(new ExtendedReport(1, List.of(new ExtendedReport.ReceiverReferenceTime(0)))).get(8) & 0xFF)
                .value("rtcp.xr.dlrr-block", () -> encode(new ExtendedReport(1, List.of(new ExtendedReport.Dlrr(
                        List.of(new ExtendedReport.DlrrEntry(2, 0, 0)))))).get(8) & 0xFF)
                .value("red.timestamp-offset.max", () -> largest(offset -> new Red.Redundant(96, offset, ByteBuffer.allocate(1)), 16_000, 17_000))
                .value("red.block-length.max", () -> largest(length -> Red.encodeHeader(List.of(new Red.Redundant(96, 0,
                        ByteBuffer.allocate(length))), 97), 1_000, 1_100))
                .value("red.header.fields", () -> {
                    var header = Red.encodeHeader(List.of(new Red.Redundant(96, 16_383, ByteBuffer.allocate(1_023))), 97);
                    var word = header.getInt(0);
                    return List.of(word >>> 31, (word >>> 24) & 0x7F, (word >>> 10) & 0x3FFF, word & 0x3FF, header.get(4) & 0xFF);
                })
                .value("dtmf.event.digits", () -> codes("0123456789"))
                .value("dtmf.event.star", () -> TelephoneEvent.eventOf('*'))
                .value("dtmf.event.hash", () -> TelephoneEvent.eventOf('#'))
                .value("dtmf.event.letters", () -> codes("ABCD"));
        return LiteralChecks.of(RtpLiteralsTest.class, probes);
    }

    /// {@return an RTP packet with an empty payload, and one header extension when `extension` is set}
    private static ByteBuffer rtp(boolean extension, boolean twoByte) {
        var writer = RtpPacketWriter.into(ByteBuffer.allocate(1500)).payloadType(96).sequence(1).timestamp(2).ssrc(3)
                .payload(ByteBuffer.allocate(0));
        if (extension) {
            writer.twoByteExtensions(twoByte).extension(1, ByteBuffer.wrap(new byte[]{9}));
        }
        return writer.finish();
    }

    private static ByteBuffer encode(RtcpPacket packet) {
        return RtcpPacket.encodeCompound(List.of(packet), 0);
    }

    private static int type(RtcpPacket packet) {
        return encode(packet).get(1) & 0xFF;
    }

    private static int format(RtcpPacket packet) {
        return encode(packet).get(0) & 0x1F;
    }

    private static TransportFeedback transportFeedback() {
        return new TransportFeedback(1, 2, 0, 0, 0, List.of(new TransportFeedback.PacketResult(0, OptionalLong.of(250))));
    }

    /// {@return the version of every RTCP packet type the writers encode}
    private static List<Integer> rtcpVersions() {
        var versions = new ArrayList<Integer>();
        for (var packet : List.<RtcpPacket>of(new SenderReport(1, 0, 0, 0, 0, List.of()), new ReceiverReport(1, List.of()),
                new Bye(List.of(1L), Optional.empty()), new App(0, 1, "test", ByteBuffer.allocate(0)),
                new Nack(1, 2, List.of(7)), new PictureLossIndication(1, 2, ByteBuffer.allocate(0)),
                new Remb(1, 100_000, List.of(2L)), transportFeedback())) {
            versions.add((encode(packet).get(0) & 0xFF) >>> 6);
        }
        return versions;
    }

    /// {@return the largest value in `from..to` that `build` accepts}
    private static int largest(java.util.function.IntConsumer build, int from, int to) {
        var largest = -1;
        for (var value = from; value <= to; value++) {
            try {
                build.accept(value);
                largest = value;
            } catch (IllegalArgumentException _) {
                // beyond the field
            }
        }
        return largest;
    }

    private static List<Integer> codes(String symbols) {
        var codes = new ArrayList<Integer>();
        for (var symbol : symbols.toCharArray()) {
            codes.add(TelephoneEvent.eventOf(symbol).orElse(-1));
        }
        return codes;
    }
}
