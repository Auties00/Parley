package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.payload.Packetizer;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import com.github.auties00.parley.sdp.SdesCrypto;
import com.github.auties00.parley.transport.SrtpTransport;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.openjdk.jmh.annotations.*;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Map;
import java.util.Random;
import java.util.SplittableRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/// Two threads sending 1,100-byte VP8 frames (two packets each), each on its own send stream of one [RtpSession]
/// with the immediate scheduler, over an AEAD_AES_128_GCM [SrtpTransport] whose lower send spins for [#sendNanos]
/// like a socket write.
///
/// The session stamps the transport-wide sequence number and the absolute send time of every packet in one order.
/// While the transport send runs under that ordering, the pair of threads sends at one thread's
/// `1/(stamp + protect + send)`; with the send after it, one thread's stamping and protection overlap the other's
/// send.
@State(Scope.Benchmark)
@BenchmarkMode(Mode.Throughput)
@OutputTimeUnit(TimeUnit.SECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
@Threads(2)
public class RtpSessionContendedBenchmark {
    /// How long the lower send spins, in nanoseconds; `0` measures building, stamping and protection alone.
    @Param({"0", "8000"})
    public long sendNanos;

    private RtpSession session;
    private final RtpSendStream[] streams = new RtpSendStream[2];
    private final AtomicInteger nextStream = new AtomicInteger();

    /// A path that spins for [#sendNanos] per datagram and drops it.
    final class SpinningPath implements DatagramTransport {
        @Override
        public void send(ByteBuffer datagram) {
            var end = System.nanoTime() + sendNanos;
            while (System.nanoTime() < end) {
                Thread.onSpinWait();
            }
            datagram.position(datagram.limit());
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
        }

        @Override
        public int maxDatagramSize() {
            return 1500;
        }

        @Override
        public void close() {
        }
    }

    private static SdesCrypto crypto(long seed) {
        var suite = SrtpCryptoSuite.AEAD_AES_128_GCM;
        var material = new byte[suite.masterKeyLength() + suite.masterSaltLength()];
        new Random(seed).nextBytes(material);
        return new SdesCrypto(1, suite, material);
    }

    @Setup
    public void setup() {
        var srtp = SrtpTransport.sdes(new SpinningPath(), crypto(1), crypto(2));
        var extensions = HeaderExtensionMap.of(Map.of(1, HeaderExtensionUris.MID, 3,
                HeaderExtensionUris.TRANSPORT_WIDE_CC, 4, HeaderExtensionUris.ABS_SEND_TIME));
        session = RtpSession.builder(srtp).manualTimers().random(new SplittableRandom(1)).localSsrc(0x1000)
                .cname("sender").extensions(extensions).build();
        for (var i = 0; i < streams.length; i++) {
            streams[i] = session.createSendStream(SendStreamConfig.builder(Integer.toString(i), 0x11223300L + i, 96,
                    90_000).extensions(extensions).build());
        }
    }

    @TearDown
    public void tearDown() {
        session.close();
    }

    /// The stream and frame one sending thread sends on.
    @State(Scope.Thread)
    public static class Sender {
        private RtpSendStream stream;
        private Packetizer packetizer;
        private final byte[] data = new byte[1100];
        private long timestamp;

        @Setup
        public void setup(RtpSessionContendedBenchmark benchmark) {
            stream = benchmark.streams[benchmark.nextStream.getAndIncrement() % benchmark.streams.length];
            packetizer = PayloadFormat.of(Codec.vp8()).packetizer();
            data[0] = 0x11;
        }
    }

    @Benchmark
    public void sendContended(Sender sender) throws IOException {
        sender.timestamp += 3000;
        var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(sender.data), sender.timestamp & 0xFFFFFFFFL,
                false);
        sender.stream.send(sender.packetizer.packetize(frame), frame.rtpTimestamp(),
                OutgoingPacketScheduler.Priority.VIDEO);
    }
}
