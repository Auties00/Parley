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
import java.util.List;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicLong;

/// The system network stack with loss in one direction: every `period`-th RTP packet of at least `minimumSize` bytes
/// that a UDP endpoint receives, or sends, is dropped, so video loses packets on its way into or out of Parley while
/// audio, RTCP, STUN and DTLS get through.
///
/// An RTP packet is told from the other traffic RFC 7983 multiplexes by its first byte (128 to 191) and from RTCP by
/// its payload type (RTCP packet types 192 to 223 fall in the byte RFC 5761 reserves); SRTP leaves both headers in
/// the clear.
final class LossyStack implements NetworkStack {
    /// The direction whose packets are lost.
    enum Direction {
        RECEIVE, SEND
    }

    private final NetworkStack system;
    private final Direction direction;
    private final int period;
    private final int minimumSize;
    private final AtomicLong dropped = new AtomicLong();
    private final java.util.concurrent.ConcurrentHashMap<Integer, AtomicLong> received =
            new java.util.concurrent.ConcurrentHashMap<>();

    LossyStack(Direction direction, int period, int minimumSize) {
        this.system = NetworkStack.system(Thread.ofVirtual().factory());
        this.direction = direction;
        this.period = period;
        this.minimumSize = minimumSize;
    }

    /// {@return the RTP packets dropped so far}
    long dropped() {
        return dropped.get();
    }

    /// {@return how many RTP packets of each payload type arrived, dropped ones included; SRTP leaves the payload
    /// type in the clear}
    java.util.Map<Integer, Long> receivedPayloadTypes() {
        var result = new java.util.TreeMap<Integer, Long>();
        received.forEach((type, count) -> result.put(type, count.get()));
        return result;
    }

    @Override
    public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
        var endpoint = system.bindUdp(local);
        var seen = new AtomicLong();
        return new DatagramEndpoint() {
            @Override
            public InetSocketAddress localAddress() {
                return endpoint.localAddress();
            }

            @Override
            public void send(ByteBuffer datagram, InetSocketAddress remote) throws IOException {
                if (direction == Direction.SEND && datagram.remaining() >= minimumSize
                        && isRtp(datagram, datagram.position()) && seen.incrementAndGet() % period == 0) {
                    dropped.incrementAndGet();
                    return;
                }
                endpoint.send(datagram, remote);
            }

            @Override
            public InetSocketAddress receive(ByteBuffer destination) throws IOException {
                while (true) {
                    var start = destination.position();
                    var source = endpoint.receive(destination);
                    var length = destination.position() - start;
                    if (length >= 12 && isRtp(destination, start)) {
                        received.computeIfAbsent(destination.get(start + 1) & 0x7f, _ -> new AtomicLong())
                                .incrementAndGet();
                    }
                    if (direction == Direction.RECEIVE && length >= minimumSize && isRtp(destination, start)
                            && seen.incrementAndGet() % period == 0) {
                        dropped.incrementAndGet();
                        destination.position(start);
                        continue;
                    }
                    return source;
                }
            }

            @Override
            public boolean setTrafficClass(int dscp) {
                return endpoint.setTrafficClass(dscp);
            }

            @Override
            public void close() {
                endpoint.close();
            }
        };
    }

    private static boolean isRtp(ByteBuffer buffer, int start) {
        var first = buffer.get(start) & 0xff;
        var type = buffer.get(start + 1) & 0x7f;
        return first >= 128 && first <= 191 && (type < 64 || type > 95);
    }

    @Override
    public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
        return system.connectTcp(remote, timeout);
    }

    @Override
    public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout)
            throws IOException {
        return system.connectTls(remote, serverName, timeout);
    }

    @Override
    public StreamListener listenTcp(InetSocketAddress local) throws IOException {
        return system.listenTcp(local);
    }

    @Override
    public List<NetworkInterfaceAddress> interfaceAddresses() throws IOException {
        return system.interfaceAddresses();
    }

    @Override
    public ThreadFactory threadFactory() {
        return system.threadFactory();
    }

    @Override
    public List<InetAddress> resolve(String hostName) throws IOException {
        return system.resolve(hostName);
    }
}
