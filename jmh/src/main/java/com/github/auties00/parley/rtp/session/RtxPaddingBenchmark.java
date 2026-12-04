package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import com.github.auties00.parley.transport.SrtpTransport;
import org.openjdk.jmh.annotations.*;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SplittableRandom;
import java.util.concurrent.TimeUnit;

/// The padding a send stream with RTX builds when the pacer asks for 1,200 bytes, as it does every few
/// milliseconds while probing or keeping an application-limited stream at its rate: an RTX copy of the newest
/// 1,000-byte packet of the history, with its MID, transport-wide sequence number and abs-send-time. With
/// `-prof gc` the allocation per operation is the packet, its buffer and queue entry, and a view of the original
/// payload: no copy of the payload, no boxed extension ids and no list of history entries.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class RtxPaddingBenchmark {
    private RtpSession session;
    private RtpSendStream stream;
    private final List<RtpSession.Outgoing> out = new ArrayList<>(8);
    private final long now = 1_000_000_000L;

    @Setup
    public void setup() throws IOException {
        var left = new MediaPipelineBenchmark.End();
        var right = new MediaPipelineBenchmark.End();
        left.peer = right;
        right.peer = left;
        var srtp = SrtpTransport.sdes(left, MediaPipelineBenchmark.crypto(1), MediaPipelineBenchmark.crypto(2));
        var extensions = HeaderExtensionMap.of(Map.of(1, HeaderExtensionUris.MID, 3,
                HeaderExtensionUris.TRANSPORT_WIDE_CC, 4, HeaderExtensionUris.ABS_SEND_TIME));
        session = RtpSession.builder(srtp).clock(() -> now).manualTimers().random(new SplittableRandom(1))
                .localSsrc(0x1000).cname("sender").extensions(extensions).build();
        stream = session.createSendStream(SendStreamConfig.builder("0", 0x11223344L, 96, 90_000)
                .extensions(extensions).rtx(0x55667788L, 97).feedback(Set.of(FeedbackMechanism.NACK)).build());
        for (var index = 0; index < 64; index++) {
            stream.send(List.of(new PacketizedPayload(ByteBuffer.allocate(1000), true, Map.of())), 3000L * index,
                    OutgoingPacketScheduler.Priority.VIDEO);
        }
    }

    @TearDown
    public void tearDown() {
        session.close();
    }

    /// Builds the padding of one pacer request.
    @Benchmark
    public int padding() {
        out.clear();
        return stream.padding(1200, out);
    }
}
