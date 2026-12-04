package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import com.github.auties00.parley.rtp.extension.Mid;
import org.openjdk.jmh.annotations.*;

import java.nio.ByteBuffer;
import java.util.Map;
import java.util.Set;
import java.util.SplittableRandom;
import java.util.concurrent.TimeUnit;

/// The receive path of one video stream without loss: every operation is one 1,000-byte VP8 packet carrying its MID,
/// a transport-wide sequence number and an abs-send-time, reaching the session one millisecond after the previous.
///
/// - `nack`: a stream with NACK and PLI, the packet delivered as it arrived.
/// - `ulpfec`: the same stream with ULPFEC, so every packet comes in RED and its primary block is rebuilt into a
///   packet of its own and copied for the FEC decoder.
///
/// `sendStreams` is the number of local send streams the session also has, each with an RTX stream, as one that
/// publishes and forwards on the same transport does: finding whether a packet carries a local SSRC costs the same
/// with 100 as with none, where it once allocated about 80 bytes per send stream for every packet received.
///
/// The packet is written once and only its sequence number, timestamp and send-time values change, so the benchmark
/// itself allocates nothing. With `-prof gc` the allocation per operation is the packet view the session parses;
/// under ULPFEC also the rebuilt packet, a view of the RED packet and the decoder's copy. Resolving the FEC and RED
/// settings, the clock rate, the routing and the work of a packet allocates nothing.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class ReceivePathBenchmark {
    private static final long SSRC = 0x11223344L;
    private static final int VP8 = 96;
    private static final int RED = 100;
    private static final int ULPFEC = 101;

    /// The stream's configuration.
    @Param({"nack", "ulpfec"})
    public String fec;

    /// The local send streams of the session.
    @Param({"0", "10", "100"})
    public int sendStreams;

    private long now = 1_000_000_000L;
    private RtpSession session;
    private PacketReceiver receiver;
    private ByteBuffer packet;
    private int length;
    private int transportSequenceOffset;
    private int absSendTimeOffset;
    private int sequence;

    @Setup
    public void setup() {
        var extensions = HeaderExtensionMap.of(Map.of(1, HeaderExtensionUris.MID, 3,
                HeaderExtensionUris.TRANSPORT_WIDE_CC, 4, HeaderExtensionUris.ABS_SEND_TIME));
        var transport = new SessionTransport() {
            @Override
            public void sendRtp(ByteBuffer plainRtp) {
            }

            @Override
            public void sendRtcp(ByteBuffer plainCompoundRtcp) {
            }

            @Override
            public void setRtpReceiver(PacketReceiver receiver) {
                ReceivePathBenchmark.this.receiver = receiver;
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
        var config = ReceiveStreamConfig.builder(VP8, 90_000).mid("0").extensions(extensions)
                .feedback(Set.of(FeedbackMechanism.NACK, FeedbackMechanism.PLI));
        // A VP8 payload descriptor starting a partition, then the rest of a 1,000-byte payload
        var vp8 = new byte[1000];
        vp8[0] = 0x10;
        ByteBuffer payload;
        int payloadType;
        if (fec.equals("ulpfec")) {
            config.fec(new FecConfig.Ulpfec(RED, ULPFEC, 10));
            var red = new byte[vp8.length + 1];
            red[0] = VP8;
            System.arraycopy(vp8, 0, red, 1, vp8.length);
            payload = ByteBuffer.wrap(red);
            payloadType = RED;
        } else {
            payload = ByteBuffer.wrap(vp8);
            payloadType = VP8;
        }
        session.createReceiveStream(config.build());
        for (var index = 0; index < sendStreams; index++) {
            session.createSendStream(SendStreamConfig.builder("s" + index, 0x5000_0000L + 2 * index, VP8, 90_000)
                    .rtx(0x5000_0001L + 2 * index, 97).build());
        }
        var written = RtpPacketWriter.into(ByteBuffer.allocate(1200)).ssrc(SSRC).payloadType(payloadType).sequence(0)
                .timestamp(0).extension(1, new Mid("0").encode()).extension(3, ByteBuffer.allocate(2))
                .extension(4, ByteBuffer.allocate(3)).payload(payload).finish();
        length = written.remaining();
        packet = ByteBuffer.allocate(length);
        packet.put(written).flip();
        try {
            var parsed = RtpPacket.parse(packet);
            transportSequenceOffset = parsed.extensionOffset(3).orElseThrow();
            absSendTimeOffset = parsed.extensionOffset(4).orElseThrow();
        } catch (RtpFormatException exception) {
            throw new IllegalStateException(exception);
        }
    }

    @TearDown
    public void tearDown() {
        session.close();
    }

    /// Receives the next packet.
    @Benchmark
    public void receive() {
        now += 1_000_000L;
        var current = sequence++ & 0xFFFF;
        packet.clear().limit(length);
        packet.putShort(2, (short) current);
        packet.putInt(4, (int) (3000L * current));
        packet.putShort(transportSequenceOffset, (short) current);
        packet.put(absSendTimeOffset, (byte) current);
        receiver.receive(packet, now);
        if ((current & 31) == 31) {
            session.tick();
        }
    }
}
