package com.github.auties00.parley.net;

import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import java.nio.ByteBuffer;
import java.util.concurrent.TimeUnit;

/// One datagram routed by a [DatagramDemux] to the receiver of its class, as a datagram carrier splits STUN, RTP and
/// a protocol of the application's own: an RTP packet, a packet of a custom class, and an unmatched one dropped and
/// counted. Each costs a table load and an array load and allocates nothing; `classify` is the table load alone.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class DatagramDemuxBenchmark {
    /// The custom class of the control packets.
    private static final int CONTROL = PacketClassifier.CUSTOM_BASE;

    private PacketReceiver lower;
    private PacketClassifier classifier;
    private ByteBuffer rtp;
    private ByteBuffer control;
    private ByteBuffer unmatched;

    /// The lower transport, which keeps the receiver the demultiplexer installs.
    private static final class Lower implements DatagramTransport {
        private PacketReceiver receiver;

        @Override
        public void send(ByteBuffer datagram) {
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
            this.receiver = receiver;
        }

        @Override
        public int maxDatagramSize() {
            return 1200;
        }

        @Override
        public void close() {
        }
    }

    @Setup
    public void setup(Blackhole blackhole) {
        classifier = PacketClassifier.builder(PacketClassifier.RFC7983).route(0x09, 0x09, CONTROL).build();
        var transport = new Lower();
        var demux = DatagramDemux.over(transport, classifier);
        PacketReceiver consumer = (packet, arrivalNanos) -> blackhole.consume(packet.get(packet.position()));
        demux.route(PacketClassifier.RTP_RTCP).setReceiver(consumer);
        demux.route(PacketClassifier.STUN).setReceiver(consumer);
        demux.route(CONTROL).setReceiver(consumer);
        lower = transport.receiver;
        rtp = ByteBuffer.allocate(200).put(0, (byte) 0x80);
        control = ByteBuffer.allocate(40).put(0, (byte) 0x09);
        unmatched = ByteBuffer.allocate(40).put(0, (byte) 0xF0);
    }

    /// Routes an RTP packet.
    @Benchmark
    public void dispatchRtp() {
        lower.receive(rtp, 1);
    }

    /// Routes a packet of the custom class.
    @Benchmark
    public void dispatchCustom() {
        lower.receive(control, 1);
    }

    /// Drops and counts a packet no class covers.
    @Benchmark
    public void dispatchUnmatched() {
        lower.receive(unmatched, 1);
    }

    /// Classifies an RTP packet without routing it.
    @Benchmark
    public int classify() {
        return classifier.classify(rtp);
    }
}
