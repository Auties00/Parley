package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.rtp.rtcp.RtcpCodecRegistry;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import org.openjdk.jmh.annotations.*;

import java.nio.ByteBuffer;
import java.util.SplittableRandom;
import java.util.concurrent.TimeUnit;

/// The regular reports of an [RtpSession] timed by a custom [RtcpIntervalPolicy], on a manual clock without timers:
/// each operation moves the clock one period and the session builds and sends the regular report of a receive-only
/// session, a receiver report, its CNAME and an extended report, plus 16 bytes of application-layer feedback an
/// [RtcpReportContributor] writes in place, appended to the compound packet or sent standalone after it as
/// `placement` says; `none` is the same report without a contributor.
///
/// With `-prof gc` the allocation per operation is the report the session builds and encodes; a compound
/// contribution adds one small object, a standalone one also the buffer it leaves in.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class RtcpCustomReportBenchmark {
    private static final long LOCAL_SSRC = 0x2000;
    private static final long MEDIA_SSRC = 0x1000;
    private static final int HINT = RtcpCodecRegistry.identifier("HINT");
    /// The period of the interval policy, in nanoseconds.
    private static final long PERIOD_NANOS = 1_000_000L;

    /// Where the contributor's packets go, or `none` for no contributor.
    @Param({"none", "COMPOUND", "STANDALONE"})
    public String placement;

    private long now = 1_000_000_000L;
    private RtpSession reporter;
    private long sent;

    /// A transport that counts the RTCP it is given.
    private final class Transport implements SessionTransport {
        @Override
        public void sendRtp(ByteBuffer plainRtp) {
        }

        @Override
        public void sendRtcp(ByteBuffer plainCompoundRtcp) {
            sent += plainCompoundRtcp.remaining();
        }

        @Override
        public void setRtpReceiver(PacketReceiver receiver) {
        }

        @Override
        public void setRtcpReceiver(PacketReceiver receiver) {
        }

        @Override
        public int protectionOverhead() {
            return 16;
        }
    }

    @Setup
    public void setup() {
        var policy = new RtcpIntervalPolicy() {
            @Override
            public long intervalNanos(RtcpIntervalContext context) {
                return PERIOD_NANOS;
            }

            @Override
            public boolean reconsiders() {
                return false;
            }
        };
        var builder = RtpSession.builder(new Transport()).clock(() -> now).manualTimers()
                .random(new SplittableRandom(1)).localSsrc(LOCAL_SSRC).cname("reporter")
                .rtcp(RtcpConfig.webrtc().withIntervalPolicy(policy));
        if (!placement.equals("none")) {
            var where = RtcpReportContributor.Placement.valueOf(placement);
            builder.reportContributor(new RtcpReportContributor() {
                @Override
                public Placement placement() {
                    return where;
                }

                @Override
                public int encodedLength(long nowNanos, long reportCount) {
                    return 16;
                }

                @Override
                public void writeTo(ByteBuffer buffer, int offset, long senderSsrc) {
                    buffer.putInt(offset, 0x8F << 24 | RtcpPacket.PAYLOAD_FEEDBACK << 16 | 3);
                    buffer.putInt(offset + 4, (int) senderSsrc);
                    buffer.putInt(offset + 8, (int) MEDIA_SSRC);
                    buffer.putInt(offset + 12, HINT);
                }
            });
        }
        reporter = builder.build();
    }

    @TearDown
    public void tearDown() {
        reporter.close();
    }

    /// Builds and sends one regular report.
    @Benchmark
    public long regularReport() {
        now += PERIOD_NANOS;
        reporter.tick();
        return sent;
    }
}
