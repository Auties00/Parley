package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.rtp.rtcp.CustomRtcp;
import com.github.auties00.parley.rtp.rtcp.PictureLossIndication;
import com.github.auties00.parley.rtp.rtcp.ReceiverReport;
import com.github.auties00.parley.rtp.rtcp.ReceptionReport;
import com.github.auties00.parley.rtp.rtcp.Remb;
import com.github.auties00.parley.rtp.rtcp.RtcpCodecRegistry;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import com.github.auties00.parley.rtp.rtcp.SourceDescription;
import com.github.auties00.parley.rtp.rtcp.TransportFeedback;
import org.openjdk.jmh.annotations.*;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.SplittableRandom;
import java.util.concurrent.TimeUnit;

/// Vendor feedback received by an [RtpSession]: each operation hands the session a compound packet of a receiver
/// report, a CNAME and a vendor key frame request, which its [RtcpCodecRegistry] decodes into the application's
/// [CustomRtcp], the session acts on as on a PLI, asking its send stream for a key frame, and hands to a congestion
/// controller's [TransportFeedbackObserver#onRtcp(RtcpPacket, long)], on a manual clock without timers.
///
/// With `-prof gc` the allocation per operation is the parse of the compound packet, the decoded request and the PLI
/// it carries, and the key frame request the stream reports.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class RtcpCustomFeedbackBenchmark {
    private static final long LOCAL_SSRC = 0x2000;
    private static final long MEDIA_SSRC = 0x1000;
    private static final long PEER_SSRC = 0x3000;
    private static final int KEY_REQUEST = RtcpCodecRegistry.identifier("KEYQ");

    private long now = 1_000_000_000L;
    private RtpSession session;
    private PacketReceiver rtcpReceiver;
    private ByteBuffer feedback;
    private long observed;
    private long keyFrames;

    /// A vendor key frame request with a request number.
    record KeyRequest(long senderSsrc, long mediaSsrc, int request) implements CustomRtcp {
        @Override
        public PictureLossIndication asPictureLossIndication() {
            return new PictureLossIndication(senderSsrc, mediaSsrc);
        }

        @Override
        public int encodedLength() {
            return 20;
        }

        @Override
        public int writeTo(ByteBuffer destination) {
            destination.putInt(0x8F << 24 | PAYLOAD_FEEDBACK << 16 | 4).putInt((int) senderSsrc)
                    .putInt((int) mediaSsrc).putInt(KEY_REQUEST).putInt(request);
            return 20;
        }
    }

    @Setup
    public void setup() {
        var transport = new SessionTransport() {
            @Override
            public void sendRtp(ByteBuffer plainRtp) {
            }

            @Override
            public void sendRtcp(ByteBuffer plainCompoundRtcp) {
            }

            @Override
            public void setRtpReceiver(PacketReceiver receiver) {
            }

            @Override
            public void setRtcpReceiver(PacketReceiver receiver) {
                rtcpReceiver = receiver;
            }

            @Override
            public int protectionOverhead() {
                return 16;
            }
        };
        var registry = RtcpCodecRegistry.builder().decoder(RtcpPacket.PAYLOAD_FEEDBACK, 15, KEY_REQUEST,
                (packet, offset, length) -> new KeyRequest(packet.getInt(offset + 4) & 0xFFFFFFFFL,
                        packet.getInt(offset + 8) & 0xFFFFFFFFL, packet.getInt(offset + 16))).build();
        session = RtpSession.builder(transport).clock(() -> now).manualTimers().random(new SplittableRandom(2))
                .localSsrc(LOCAL_SSRC).cname("receiver").rtcpCodecs(registry)
                .feedbackObserver(new TransportFeedbackObserver() {
                    @Override
                    public void onPacketSent(SentPacket packet) {
                    }

                    @Override
                    public void onTransportFeedback(TransportFeedback feedback, long arrivalNanos) {
                    }

                    @Override
                    public void onRemb(Remb remb, long arrivalNanos) {
                    }

                    @Override
                    public void onReceptionReports(List<ReceptionReport> reports, long rttNanos, long arrivalNanos) {
                    }

                    @Override
                    public void onRtcp(RtcpPacket packet, long arrivalNanos) {
                        observed++;
                    }
                }).build();
        session.createSendStream(SendStreamConfig.builder("v", MEDIA_SSRC, 96, 90_000)
                .keyFrameRequestListener(_ -> keyFrames++).build());
        feedback = RtcpPacket.encodeCompound(List.of(new ReceiverReport(PEER_SSRC, List.of()),
                SourceDescription.ofCname(PEER_SSRC, "peer"), new KeyRequest(PEER_SSRC, MEDIA_SSRC, 1)), 0);
    }

    @TearDown
    public void tearDown() {
        session.close();
    }

    /// Receives one compound packet carrying a vendor key frame request.
    @Benchmark
    public long receive() {
        now += 20_000_000L;
        rtcpReceiver.receive(feedback.duplicate(), now);
        return observed + keyFrames;
    }
}
