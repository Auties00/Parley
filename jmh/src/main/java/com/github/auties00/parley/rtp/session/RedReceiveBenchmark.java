package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import com.github.auties00.parley.rtp.extension.Mid;
import com.github.auties00.parley.rtp.fec.Red;
import org.openjdk.jmh.annotations.*;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.SplittableRandom;
import java.util.concurrent.TimeUnit;

/// The receive path of one RED audio stream (RFC 2198, a 120-byte Opus primary and one redundant block) with a
/// reorder delay: every operation is four packets, the last two swapped, so one primary rebuilt from its RED packet
/// in four is held for reordering before it is delivered.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class RedReceiveBenchmark {
    private static final long SSRC = 0x11223344L;
    private static final int[] ORDER = {0, 1, 3, 2};

    private long now = 1_000_000_000L;
    private RtpSession session;
    private PacketReceiver receiver;
    private ByteBuffer packet;
    private final byte[] primary = new byte[120];
    private final ByteBuffer mid = new Mid("0").encode();
    private int sequence;

    @Setup
    public void setup() {
        var extensions = HeaderExtensionMap.of(Map.of(1, HeaderExtensionUris.MID));
        var transport = new SessionTransport() {
            @Override
            public void sendRtp(ByteBuffer plainRtp) {
            }

            @Override
            public void sendRtcp(ByteBuffer plainCompoundRtcp) {
            }

            @Override
            public void setRtpReceiver(PacketReceiver receiver) {
                RedReceiveBenchmark.this.receiver = receiver;
            }

            @Override
            public void setRtcpReceiver(PacketReceiver receiver) {
            }

            @Override
            public int protectionOverhead() {
                return 0;
            }
        };
        session = RtpSession.builder(transport).clock(() -> now).manualTimers().random(new SplittableRandom(1))
                .localSsrc(0x2000).cname("receiver").extensions(extensions).build();
        session.createReceiveStream(ReceiveStreamConfig.builder(111, 48_000).mid("0").redPayloadType(63)
                .reorderDelay(Duration.ofMillis(60)).extensions(extensions).build());
        packet = ByteBuffer.allocate(400);
        primary[0] = (byte) 0xF8;
    }

    @TearDown
    public void tearDown() {
        session.close();
    }

    /// Receives four RED packets, the last two out of order.
    @Benchmark
    public void receive() {
        var base = sequence;
        sequence += 4;
        for (var offset : ORDER) {
            now += 20_000_000L;
            var current = (base + offset) & 0xFFFF;
            var body = Red.encode(List.of(new Red.Redundant(111, 960, ByteBuffer.wrap(primary))), 111,
                    ByteBuffer.wrap(primary));
            var written = RtpPacketWriter.into(packet.clear()).ssrc(SSRC).payloadType(63).sequence(current)
                    .timestamp(960L * (base + offset) & 0xFFFFFFFFL).extension(1, mid.duplicate()).payload(body)
                    .finish();
            receiver.receive(written, now);
        }
        session.tick();
    }
}
