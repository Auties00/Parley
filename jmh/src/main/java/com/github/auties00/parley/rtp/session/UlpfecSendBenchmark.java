package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import org.openjdk.jmh.annotations.*;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.SplittableRandom;
import java.util.concurrent.TimeUnit;

/// The send path of one video stream with ULPFEC at 50% in RED (RFC 5109, RFC 2198): a frame of five 1,000-byte
/// payloads, which the stream sends with their repair packets, run with escape analysis off. The figure then counts
/// every object the path creates per frame, whatever the JIT would have eliminated, so the allocation check gates it
/// strictly: one more object per repair packet fails it (a one-byte RED header buffer and two empty-list iterators
/// once were made for each).
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector", "-XX:-DoEscapeAnalysis"})
public class UlpfecSendBenchmark {
    private long now = 1_000_000_000L;
    private RtpSession session;
    private RtpSendStream stream;
    private final List<ByteBuffer> payloads = new ArrayList<>();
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
        stream = session.createSendStream(SendStreamConfig.builder("0", 0x11223344L, 96, 90_000)
                .extensions(extensions).fec(new FecConfig.Ulpfec(100, 101, 50)).build());
        var random = new SplittableRandom(3);
        for (var index = 0; index < 5; index++) {
            var payload = new byte[1000];
            random.nextBytes(payload);
            payloads.add(ByteBuffer.wrap(payload));
        }
    }

    @TearDown
    public void tearDown() {
        session.close();
    }

    /// Sends one five-packet frame and its ULPFEC repair packets.
    @Benchmark
    public void send() throws IOException {
        now += 33_000_000L;
        timestamp += 3000;
        var frame = new ArrayList<PacketizedPayload>(payloads.size());
        for (var index = 0; index < payloads.size(); index++) {
            frame.add(new PacketizedPayload(payloads.get(index).duplicate(), index == payloads.size() - 1,
                    Map.of()));
        }
        stream.send(frame, timestamp & 0xFFFFFFFFL, OutgoingPacketScheduler.Priority.VIDEO);
        session.tick();
    }
}
