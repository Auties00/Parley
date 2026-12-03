package com.github.auties00.parley.it;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.List;
import java.util.Random;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/// A network stack whose outgoing UDP datagrams take a one-way delay to leave, plus an optional jitter that never
/// reorders them and an optional random loss of any datagram (STUN, DTLS, SCTP and RTCP as much as RTP), so a test
/// reaches the regime of a real path: a response arriving after the next `Ta` tick, a request crossing the peer's,
/// a handshake flight retransmitted before its answer is back.
///
/// Two peers that each use a stack delaying by half a round trip see that round trip on every path between them,
/// including the one through a TURN server over UDP. TCP and TLS connections are not delayed.
final class DelayingStack implements NetworkStack {
    /// The one thread every stack's delayed datagrams leave on. Its tasks run in the order of their trigger times,
    /// which the executor forms from a clock reading of its own, so an endpoint keeps its datagrams in a queue and
    /// each task sends the head of it.
    private static final ScheduledThreadPoolExecutor LINK = link();

    private final NetworkStack delegate;
    private final long delayNanos;
    private final long jitterNanos;
    private final double loss;
    private final Random random;
    private final AtomicLong dropped = new AtomicLong();
    private final AtomicLong sent = new AtomicLong();

    private DelayingStack(NetworkStack delegate, Duration delay, Duration jitter, double loss, long seed) {
        this.delegate = delegate;
        this.delayNanos = delay.toNanos();
        this.jitterNanos = jitter.toNanos();
        this.loss = loss;
        this.random = new Random(seed);
    }

    private static ScheduledThreadPoolExecutor link() {
        var executor = new ScheduledThreadPoolExecutor(1, Thread.ofPlatform().name("it-delay").daemon().factory());
        executor.setRemoveOnCancelPolicy(true);
        return executor;
    }

    /// {@return a stack over the loopback-only one of [Loopback#peer()] whose datagrams each take half of
    /// `roundTrip` to leave}
    static DelayingStack halfRoundTrip(Duration roundTrip) {
        return over(LoopbackOnlyStack.create(), roundTrip.dividedBy(2), Duration.ZERO, 0, 1);
    }

    /// {@return a stack over `delegate` delaying each datagram by `delay` plus up to `jitter` more, without
    /// reordering, after dropping it with probability `loss`, drawn from `seed`}
    static DelayingStack over(NetworkStack delegate, Duration delay, Duration jitter, double loss, long seed) {
        return new DelayingStack(delegate, delay, jitter, loss, seed);
    }

    /// {@return the datagrams dropped so far}
    long dropped() {
        return dropped.get();
    }

    /// {@return the datagrams sent so far, dropped ones included}
    long sent() {
        return sent.get();
    }

    @Override
    public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
        return new Delayed(delegate.bindUdp(local));
    }

    /// An endpoint whose sends leave on the delay thread.
    private final class Delayed implements DatagramEndpoint {
        private final DatagramEndpoint endpoint;

        /// The time the last datagram leaves, which the next never precedes; guarded by `this`.
        private long lastDueNanos;

        /// The datagrams on the way in the order they were sent, one per scheduled task; guarded by `this`.
        private final ArrayDeque<Pending> pending = new ArrayDeque<>();

        Delayed(DatagramEndpoint endpoint) {
            this.endpoint = endpoint;
        }

        @Override
        public InetSocketAddress localAddress() {
            return endpoint.localAddress();
        }

        @Override
        public void send(ByteBuffer datagram, InetSocketAddress remote) throws IOException {
            sent.incrementAndGet();
            boolean drop;
            long jitter;
            synchronized (random) {
                drop = loss > 0 && random.nextDouble() < loss;
                jitter = jitterNanos > 0 ? (long) (random.nextDouble() * jitterNanos) : 0;
            }
            if (drop) {
                dropped.incrementAndGet();
                datagram.position(datagram.limit());
                return;
            }
            if (delayNanos == 0 && jitterNanos == 0) {
                endpoint.send(datagram, remote);
                return;
            }
            var copy = ByteBuffer.allocate(datagram.remaining()).put(datagram).flip();
            long wait;
            synchronized (this) {
                var now = System.nanoTime();
                lastDueNanos = Math.max(now + delayNanos + jitter, lastDueNanos);
                wait = lastDueNanos - now;
                pending.add(new Pending(copy, remote));
                LINK.schedule(this::sendNext, wait, TimeUnit.NANOSECONDS);
            }
        }

        /// Sends the oldest datagram on the way. No task runs before the time its own datagram is due, and none is
        /// due before the oldest, so the oldest is due whichever task of this endpoint runs first.
        private void sendNext() {
            Pending next;
            synchronized (this) {
                next = pending.poll();
            }
            try {
                endpoint.send(next.datagram(), next.remote());
            } catch (IOException exception) {
                // the endpoint closed while its datagram was on the way, as a path loses it
            }
        }

        @Override
        public InetSocketAddress receive(ByteBuffer destination) throws IOException {
            return endpoint.receive(destination);
        }

        @Override
        public boolean setTrafficClass(int dscp) {
            return endpoint.setTrafficClass(dscp);
        }

        @Override
        public void close() {
            endpoint.close();
        }
    }

    /// A datagram on the way to `remote`.
    private record Pending(ByteBuffer datagram, InetSocketAddress remote) {
    }

    @Override
    public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
        return delegate.connectTcp(remote, timeout);
    }

    @Override
    public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout)
            throws IOException {
        return delegate.connectTls(remote, serverName, timeout);
    }

    @Override
    public StreamListener listenTcp(InetSocketAddress local) throws IOException {
        return delegate.listenTcp(local);
    }

    @Override
    public List<NetworkInterfaceAddress> interfaceAddresses() throws IOException {
        return delegate.interfaceAddresses();
    }

    @Override
    public ThreadFactory threadFactory() {
        return delegate.threadFactory();
    }

    @Override
    public List<InetAddress> resolve(String hostName) throws IOException {
        return delegate.resolve(hostName);
    }
}
