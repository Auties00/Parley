package com.github.auties00.parley.net;

import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import java.nio.ByteBuffer;
import java.util.concurrent.TimeUnit;

/// One 1,200-byte datagram through a [SwitchableDatagramTransport] each way: sent to the current path (`send`), and
/// delivered by a path to the transport's receiver (`deliver`, a draining one in `deliverDraining`), both of which
/// must allocate nothing and hand nothing to another thread per datagram.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class SwitchablePathBenchmark {
    /// A path that consumes what it is sent and remembers the receiver it is given.
    private static final class SinkPath implements DatagramTransport {
        private final Blackhole blackhole;
        private PacketReceiver receiver;

        SinkPath(Blackhole blackhole) {
            this.blackhole = blackhole;
        }

        @Override
        public void send(ByteBuffer datagram) {
            blackhole.consume(datagram.remaining());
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

    private SwitchableDatagramTransport transport;
    private SinkPath current;
    private SinkPath previous;
    private ByteBuffer datagram;

    @Setup
    public void setup(Blackhole blackhole) {
        previous = new SinkPath(blackhole);
        current = new SinkPath(blackhole);
        transport = SwitchableDatagramTransport.over(previous);
        transport.switchTo(current);
        transport.setReceiver((packet, arrivalNanos) -> blackhole.consume(packet.get(packet.position())));
        datagram = ByteBuffer.allocate(1200);
    }

    @TearDown
    public void tearDown() {
        transport.close();
    }

    /// Sends one datagram on the current path.
    @Benchmark
    public void send() throws Exception {
        transport.send(datagram.clear());
    }

    /// Delivers one datagram of the current path to the receiver.
    @Benchmark
    public void deliver() {
        current.receiver.receive(datagram.clear(), 0);
    }

    /// Delivers one datagram of the draining path to the receiver.
    @Benchmark
    public void deliverDraining() {
        previous.receiver.receive(datagram.clear(), 0);
    }
}
