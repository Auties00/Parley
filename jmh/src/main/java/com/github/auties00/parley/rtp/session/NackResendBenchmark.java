package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import com.github.auties00.parley.rtp.rtcp.Nack;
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

/// A send stream with NACK and no RTX, as audio and video without RTX negotiate, losing a whole frame: each operation
/// sends a frame of 64 packets of 1,000 bytes over SDES SRTP and then serves a NACK naming every packet of the frame
/// before it, protecting and sending each resend. The clock moves 33 ms per frame, so every NACKed packet is still in
/// the history and the retransmission budget always has the media bytes to pay for it.
///
/// With `-prof gc` the allocation per operation is the frame's 64 packets and their queue entries, plus per resend a
/// read-only view of the history's bytes and its queue entry: no copy of the packet and no parse of it before the
/// transport protects it from its scratch buffer.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class NackResendBenchmark {
    private static final int PACKETS = 64;
    private static final long SSRC = 0x11223344L;
    /// Every sequence number boxed once, so building the NACK boxes nothing.
    private static final Integer[] BOXED = new Integer[1 << 16];

    static {
        for (var sequence = 0; sequence < BOXED.length; sequence++) {
            BOXED[sequence] = sequence;
        }
    }

    private RtpSession session;
    private RtpSendStream stream;
    private List<PacketizedPayload> frame;
    private final List<RtpSession.Outgoing> out = new ArrayList<>(PACKETS);
    private long now = 1_000_000_000L;
    private int firstSequence;
    private long timestamp;
    private Nack nack;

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
        stream = session.createSendStream(SendStreamConfig.builder("0", SSRC, 96, 90_000)
                .extensions(extensions).feedback(Set.of(FeedbackMechanism.NACK)).build());
        var payloads = new ArrayList<PacketizedPayload>(PACKETS);
        for (var index = 0; index < PACKETS; index++) {
            payloads.add(PacketizedPayload.of(ByteBuffer.allocate(1000), index == PACKETS - 1));
        }
        frame = List.copyOf(payloads);
        sendFrame();
    }

    @TearDown
    public void tearDown() {
        session.close();
    }

    /// Sends the next frame and remembers the NACK of every packet of it.
    private void sendFrame() throws IOException {
        firstSequence = stream.nextSequences()[0];
        stream.send(frame, timestamp, OutgoingPacketScheduler.Priority.VIDEO);
        timestamp += 3000;
        var sequences = new ArrayList<Integer>(PACKETS);
        for (var index = 0; index < PACKETS; index++) {
            sequences.add(BOXED[(firstSequence + index) & 0xFFFF]);
        }
        nack = new Nack(0x1000, SSRC, sequences);
    }

    /// Serves the NACK of the previous frame after sending the next one, and sends every resend.
    @Benchmark
    public int resend() throws IOException {
        var lost = nack;
        now += 33_000_000L;
        sendFrame();
        out.clear();
        stream.onNack(lost, now, -1, out);
        for (var index = 0; index < out.size(); index++) {
            var packet = out.get(index);
            packet.send(packet.buffer());
        }
        return out.size();
    }
}
