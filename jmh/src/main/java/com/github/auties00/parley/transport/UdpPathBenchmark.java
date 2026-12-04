package com.github.auties00.parley.transport;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.MonotonicClock;
import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/// The delivery of one received datagram by [UdpPath] to its receiver, with and without source latching, which must
/// allocate nothing per datagram.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class UdpPathBenchmark {
    @Param({"false", "true"})
    public boolean latching;

    private UdpPath path;
    private ByteBuffer datagram;
    private InetSocketAddress source;
    private final CountDownLatch closed = new CountDownLatch(1);

    @Setup
    public void setup(Blackhole blackhole) {
        source = new InetSocketAddress(InetAddress.ofLiteral("192.0.2.1"), 5000);
        var endpoint = new DatagramEndpoint() {
            @Override
            public InetSocketAddress localAddress() {
                return new InetSocketAddress(0);
            }

            @Override
            public void send(ByteBuffer datagram, InetSocketAddress remote) {
            }

            @Override
            public InetSocketAddress receive(ByteBuffer destination) throws IOException {
                try {
                    closed.await();
                } catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                }
                throw new IOException("closed");
            }

            @Override
            public void close() {
                closed.countDown();
            }
        };
        path = new UdpPath(endpoint, MonotonicClock.system(), Thread.ofVirtual().factory(), _ -> { });
        path.connect(source, latching, false);
        path.setReceiver((packet, arrival) -> {
            blackhole.consume(packet.get(packet.position()));
            path.confirmSource();
        });
        datagram = ByteBuffer.allocate(1200);
    }

    @TearDown
    public void tearDown() {
        path.close();
    }

    /// Delivers one datagram to the receiver, which confirms its source.
    @Benchmark
    public void deliver() {
        path.deliver(datagram.clear(), source, 0);
    }
}
