package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.cc.CustomSendTimeSource;
import com.github.auties00.parley.cc.RembGenerator;
import com.github.auties00.parley.cc.SendTimeSource;
import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import java.io.IOException;
import java.net.URI;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.Map;
import java.util.SplittableRandom;
import java.util.concurrent.TimeUnit;

/// One 30 fps video packet into a receive-side estimator through an RTP session's arrival observer, on one thread with
/// nothing timed beside it, the estimator reading each packet's departure time from `abs-send-time`
/// (`source=absSendTime`, the sender writing the extension), from the RTP timestamp (`source=rtpTimestamp`, the
/// sender writing none), or from a 32-bit send time in microseconds, an element of the application's own that the
/// sender stamps as each packet leaves and a [CustomSendTimeSource] reads (`source=custom`). The estimator only
/// estimates and tells a listener, as a custom controller's receive side would use it; the session hands it the
/// arrival as primitive values through [RembGenerator#arrivalObserver()], so with `-prof gc` the figure is what the
/// estimator allocates per packet, a share of its occasional estimate.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class RembSendTimeBenchmark {
    @Param({"absSendTime", "rtpTimestamp", "custom"})
    public String source;

    private long now = 1_000_000_000L;
    private RtpSession sender;
    private RtpSession receiver;
    private RtpSendStream stream;
    private RembGenerator generator;
    private List<PacketizedPayload> payloads;
    private long timestamp;
    private int packet;

    @Setup
    public void setup(Blackhole blackhole) {
        var left = new CustomCongestionControllerBenchmark.LoopTransport();
        var right = new CustomCongestionControllerBenchmark.LoopTransport();
        left.peer = right;
        right.peer = left;
        var extensions = switch (source) {
            case "absSendTime" -> HeaderExtensionMap.of(Map.of(5, HeaderExtensionUris.ABS_SEND_TIME));
            case "custom" -> HeaderExtensionMap.of(Map.of(7, SendMicros.SEND_MICROS))
                    .withStampedUri(SendMicros.SEND_MICROS);
            default -> HeaderExtensionMap.empty();
        };
        generator = RembGenerator.create(0x2000, () -> now, blackhole::consume, switch (source) {
            case "absSendTime" -> SendTimeSource.absSendTime();
            case "custom" -> new SendMicros();
            default -> SendTimeSource.rtpTimestamp(96, 90_000);
        }, blackhole::consume, false);
        sender = RtpSession.builder(left).clock(() -> now).manualTimers().random(new SplittableRandom(1))
                .localSsrc(0x1000).cname("sender").build();
        receiver = RtpSession.builder(right).clock(() -> now).manualTimers().random(new SplittableRandom(2))
                .localSsrc(0x2000).cname("receiver").extensions(extensions)
                .arrivalObserver(generator.arrivalObserver()).build();
        var config = SendStreamConfig.bySsrc(0x11223344L, 96, 90_000).extensions(extensions);
        if (source.equals("custom")) {
            config.stamper(new SendMicros());
        }
        stream = sender.createSendStream(config.build());
        receiver.createReceiveStream(ReceiveStreamConfig.bySsrc(0x11223344L, 96, 90_000).extensions(extensions)
                .build());
        var data = new byte[1_000];
        new SplittableRandom(3).nextBytes(data);
        payloads = List.of(new PacketizedPayload(ByteBuffer.wrap(data), true, Map.of()));
        this.left = left;
    }

    /// The sending end, whose time stamps the arrivals at the receiving one.
    private CustomCongestionControllerBenchmark.LoopTransport left;

    /// The send time of `source=custom`: microseconds of the sender's clock in a 32-bit element, which the sender
    /// stamps and the estimator reads.
    static final class SendMicros implements SendTimeStamper, CustomSendTimeSource {
        static final URI SEND_MICROS = URI.create("urn:example:params:rtp-hdrext:send-micros");

        @Override
        public int reservedLength(boolean frameStart, boolean keyFrame) {
            return 4;
        }

        @Override
        public void stamp(ByteBuffer packet, int offset, int length, long ssrc, int sequence, long sendNanos,
                          boolean retransmission) {
            packet.putInt(offset, (int) (sendNanos / 1_000));
        }

        @Override
        public URI extensionUri() {
            return SEND_MICROS;
        }

        @Override
        public int bits() {
            return 32;
        }

        @Override
        public long ticksPerSecond() {
            return 1_000_000;
        }

        @Override
        public long sendTime(ByteBuffer packet, int offset, int length) {
            return length == 4 ? packet.getInt(offset) & 0xFFFF_FFFFL : ABSENT;
        }
    }

    @TearDown
    public void tearDown() {
        sender.close();
        receiver.close();
        generator.close();
    }

    /// Sends one packet of a four-packet frame, which arrives at once on the receiving session's clock.
    @Benchmark
    public long receive() throws IOException {
        if ((packet++ & 3) == 0) {
            timestamp += 3_000;
            now += 33_333_333L;
        }
        left.now = now + (packet & 3) * 200_000L;
        stream.send(payloads, timestamp & 0xFFFFFFFFL, OutgoingPacketScheduler.Priority.VIDEO);
        return packet;
    }
}
