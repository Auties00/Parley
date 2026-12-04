package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunMethod;
import org.openjdk.jmh.annotations.*;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;

/// The shared UDP port of a server with many agents, each holding the dozen live transactions RFC 7675 consent checks
/// keep: one STUN request sent through an agent's share, and one agent leaving and another joining. Both cost the
/// same whatever the number of agents, where a sweep of every transaction on each send, and a scan of every route
/// on each close, made them grow with it.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class IceUdpMuxBenchmark {
    /// The transactions each agent keeps live, one consent check every five seconds for a minute.
    private static final int TRANSACTIONS_PER_AGENT = 12;

    /// The distinct transaction ids the measured share cycles through, so the table does not grow during a run.
    private static final int MEASURED_IDS = 1024;

    @Param({"300", "5000"})
    public int agents;

    private IceUdpMux mux;
    private IceUdpMux.Share measured;
    private ByteBuffer[] requests;
    private InetSocketAddress remote;
    private int next;
    private int joined;

    /// A stack whose one socket absorbs every datagram sent and never receives one.
    private static final class SinkStack implements NetworkStack {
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

    /// {@return an encoded Binding request naming `username`}
    private static ByteBuffer request(String username) {
        var encoded = StunMessage.request(StunMethod.BINDING, List.of(new StunAttribute.Username(username))).encode(true);
        return ByteBuffer.allocate(encoded.remaining()).put(encoded).flip();
    }

    @Setup
    public void setup() throws IOException {
        var host = InetAddress.ofLiteral("10.0.0.1");
        mux = IceUdpMux.open(new SinkStack(), new InetSocketAddress(host, 3478));
        remote = new InetSocketAddress(InetAddress.ofLiteral("192.0.2.1"), 9);
        var shares = new ArrayList<IceUdpMux.Share>();
        for (var agent = 0; agent < agents; agent++) {
            var share = mux.share(host, "agent" + agent);
            for (var transaction = 0; transaction < TRANSACTIONS_PER_AGENT; transaction++) {
                share.send(request("remote:agent" + agent), remote);
            }
            shares.add(share);
        }
        measured = shares.getFirst();
        requests = new ByteBuffer[MEASURED_IDS];
        for (var index = 0; index < MEASURED_IDS; index++) {
            requests[index] = request("remote:agent0");
        }
    }

    @TearDown
    public void tearDown() {
        mux.close();
    }

    /// Sends one STUN request through an agent's share.
    @Benchmark
    public void send() throws IOException {
        var request = requests[next];
        next = (next + 1) & (MEASURED_IDS - 1);
        measured.send(request.duplicate(), remote);
    }

    /// Closes one agent's share and opens another's, as agents leave and join.
    @Benchmark
    public void churn() throws IOException {
        var host = InetAddress.ofLiteral("10.0.0.1");
        var share = mux.share(host, "churn" + (joined++ & 1023));
        share.confirm(remote);
        share.close();
    }
}
