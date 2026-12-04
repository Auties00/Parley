package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;
import org.openjdk.jmh.annotations.*;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;

/// The ingress of a server's shared UDP port: one 1,200-byte media datagram from a peer the agent already confirmed,
/// routed by its source address to the agent's share and taken from the share by the agent's reader, as an SFU
/// receives every RTP packet. `receive` is the path the agent reads, which lends it the queued copy; `receiveCopy`
/// copies the datagram once more into the reader's buffer, as a plain [DatagramEndpoint] receive does. The socket
/// read itself is left out, so the figures are the mux's own cost per packet.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class IceUdpMuxReceiveBenchmark {
    /// A media datagram above the typical video packet and below the path MTU.
    private static final int DATAGRAM_LENGTH = 1200;

    @Param({"1", "300"})
    public int agents;

    private IceUdpMux mux;
    private IceUdpMux.Share measured;
    private ByteBuffer datagram;
    private ByteBuffer destination;
    private InetSocketAddress source;

    /// A stack whose one socket never receives a datagram, so only the benchmark feeds the mux.
    private static final class IdleStack implements NetworkStack {
        private final ThreadFactory threads = Thread.ofVirtual().factory();

        @Override
        public DatagramEndpoint bindUdp(InetSocketAddress local) {
            var closed = new CountDownLatch(1);
            return new DatagramEndpoint() {
                @Override
                public InetSocketAddress localAddress() {
                    return new InetSocketAddress(local.getAddress(), 3478);
                }

                @Override
                public void send(ByteBuffer datagram, InetSocketAddress to) {
                    datagram.position(datagram.limit());
                }

                @Override
                public InetSocketAddress receive(ByteBuffer destination) throws IOException {
                    try {
                        closed.await();
                    } catch (InterruptedException exception) {
                        Thread.currentThread().interrupt();
                    }
                    throw new java.nio.channels.ClosedChannelException();
                }

                @Override
                public void close() {
                    closed.countDown();
                }
            };
        }

        @Override
        public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
            throw new IOException("no TCP");
        }

        @Override
        public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout)
                throws IOException {
            throw new IOException("no TLS");
        }

        @Override
        public StreamListener listenTcp(InetSocketAddress local) throws IOException {
            throw new IOException("no TCP");
        }

        @Override
        public List<NetworkInterfaceAddress> interfaceAddresses() {
            return List.of();
        }

        @Override
        public ThreadFactory threadFactory() {
            return threads;
        }
    }

    @Setup
    public void setup() throws IOException {
        var host = InetAddress.ofLiteral("10.0.0.1");
        mux = IceUdpMux.open(new IdleStack(), new InetSocketAddress(host, 3478));
        for (var agent = 0; agent < agents; agent++) {
            var share = mux.share(host, "agent" + agent);
            var remote = new InetSocketAddress(InetAddress.ofLiteral("192.0.2." + (1 + agent % 250)), 10_000 + agent);
            share.confirm(remote);
            if (agent == 0) {
                measured = share;
                source = remote;
            }
        }
        var bytes = new byte[DATAGRAM_LENGTH];
        // an RTP header, version 2, so the mux routes the datagram by its source rather than as STUN
        bytes[0] = (byte) 0x80;
        bytes[1] = 111;
        datagram = ByteBuffer.wrap(bytes);
        destination = ByteBuffer.allocate(0x10000);
    }

    @TearDown
    public void tearDown() {
        mux.close();
    }

    /// Routes one datagram to its share and reads it as the agent does, in place.
    @Benchmark
    public int receive() throws IOException {
        mux.deliver(datagram.clear(), source);
        var slot = measured.lend();
        try {
            var packet = slot.packet();
            return packet.get(packet.limit() - 1) + packet.remaining();
        } finally {
            measured.giveBack(slot);
        }
    }

    /// Routes one datagram to its share and copies it into a reader's buffer.
    @Benchmark
    public int receiveCopy() throws IOException {
        mux.deliver(datagram.clear(), source);
        measured.receive(destination.clear());
        return destination.position();
    }
}
