package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import org.openjdk.jmh.annotations.*;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.Map;
import java.util.SplittableRandom;
import java.util.concurrent.TimeUnit;

/// The send path of one RED audio stream (RFC 2198) as Opus RED uses it: 60-byte frames, each packet repeating the
/// two before it. With `-prof gc` the allocation per operation is the packet, its queue entry and the history copy of
/// the frame; the redundant frames go from the history into the packet without an intermediate header buffer.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class RedSendBenchmark {
    private long now = 1_000_000_000L;
    private RtpSession session;
    private RtpSendStream stream;
    private final ByteBuffer frame = ByteBuffer.allocate(60);
    private long timestamp;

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
                .localSsrc(0x1000).cname("sender").extensions(extensions).build();
        stream = session.createSendStream(SendStreamConfig.builder("0", 0x11223344L, 111, 48_000)
                .extensions(extensions).red(new RedConfig(63, 2)).build());
        frame.put(0, (byte) 0xF8);
    }

    @TearDown
    public void tearDown() {
        session.close();
    }

    /// Sends one 20 ms frame wrapped in RED with two redundant frames.
    @Benchmark
    public void send() throws IOException {
        now += 20_000_000L;
        timestamp += 960;
        stream.send(List.of(new PacketizedPayload(frame.duplicate(), true, Map.of())), timestamp & 0xFFFFFFFFL,
                OutgoingPacketScheduler.Priority.AUDIO);
        session.tick();
    }
}
