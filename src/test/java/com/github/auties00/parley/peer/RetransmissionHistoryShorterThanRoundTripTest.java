package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;
import com.github.auties00.parley.stats.InboundRtpStreamStats;
import com.github.auties00.parley.stats.RemoteOutboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// A video sender keeps its sent packets for retransmission for the longer of its history length (one second by
/// default) and three round trips, so NACKs on a path whose round trip is longer than a second are still answered.
/// Each peer's datagrams take half the round trip to leave; the sender loses one in 150 of its first transmissions of
/// video (never a retransmission, RTCP or anything else). FEC is left out.
@DisplayName("video retransmission on a path whose round trip is longer than the send history")
@Timeout(value = 180, unit = TimeUnit.SECONDS)
class RetransmissionHistoryShorterThanRoundTripTest {
    /// Delays every outgoing UDP datagram by a fixed one-way delay, in order, and drops every `period`-th RTP packet
    /// whose payload type is [#dropPayloadType] (SRTP leaves the RTP header in the clear).
    static final class PathStack implements NetworkStack {
        private static final ScheduledThreadPoolExecutor LINK = new ScheduledThreadPoolExecutor(1,
                Thread.ofPlatform().name("history-test-link").daemon().factory());
        private final NetworkStack delegate = NetworkStack.system(Thread.ofVirtual().name("history-test-net-", 0).factory());
        private final long delayNanos;
        private final int period;
        volatile int dropPayloadType = -1;
        final AtomicLong dropped = new AtomicLong();
        private final AtomicInteger seen = new AtomicInteger();

        PathStack(Duration oneWay, int period) {
            this.delayNanos = oneWay.toNanos();
            this.period = period;
        }

        @Override
        public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
            var endpoint = delegate.bindUdp(local);
            var queue = new ArrayDeque<Object[]>();
            return new DatagramEndpoint() {
                @Override
                public InetSocketAddress localAddress() {
                    return endpoint.localAddress();
                }

                @Override
                public void send(ByteBuffer datagram, InetSocketAddress remote) {
                    var first = datagram.get(datagram.position()) & 0xFF;
                    if (first >= 128 && first <= 191 && datagram.remaining() > 12
                            && (datagram.get(datagram.position() + 1) & 0x7F) == dropPayloadType
                            && seen.incrementAndGet() % period == 0) {
                        dropped.incrementAndGet();
                        datagram.position(datagram.limit());
                        return;
                    }
                    var copy = ByteBuffer.allocate(datagram.remaining()).put(datagram).flip();
                    synchronized (queue) {
                        queue.add(new Object[]{copy, remote});
                    }
                    LINK.schedule(() -> {
                        Object[] next;
                        synchronized (queue) {
                            next = queue.poll();
                        }
                        try {
                            endpoint.send((ByteBuffer) next[0], (InetSocketAddress) next[1]);
                        } catch (IOException ignored) {
                            // the endpoint closed while the datagram was on its way
                        }
                    }, delayNanos, TimeUnit.NANOSECONDS);
                }

                @Override
                public InetSocketAddress receive(ByteBuffer destination) throws IOException {
                    return endpoint.receive(destination);
                }

                @Override
                public void close() {
                    endpoint.close();
                }
            };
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
            return delegate.interfaceAddresses().stream()
                    .filter(address -> address.loopback() && address.address() instanceof Inet4Address).toList();
        }

        @Override
        public ThreadFactory threadFactory() {
            return delegate.threadFactory();
        }
    }

    /// {@return a frame of `size` bytes whose first byte marks a VP8 key frame or not and whose last eight bytes hold
    /// the frame's index}
    private static EncodedFrame frame(long index, int size, boolean keyFrame) {
        var payload = new byte[size];
        payload[0] = (byte) (keyFrame ? 0x10 : 0x11);
        for (var position = 1; position < size - Long.BYTES; position++) {
            payload[position] = (byte) (position * 31 + index);
        }
        ByteBuffer.wrap(payload).putLong(size - Long.BYTES, index);
        return EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(payload), index * 3000L, keyFrame);
    }

    private static PeerConnection peer(PathStack stack, List<Codec> codecs) {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .codecs(codecs)
                .networkStack(stack)
                .build());
    }

    @ParameterizedTest(name = "{0} ms round trip")
    @ValueSource(ints = {600, 1400})
    @DisplayName("answers the NACKs of lost video packets with retransmissions")
    void retransmitted(int roundTripMillis) throws Exception {
        com.github.auties00.parley.it.RealtimeTimer.assumeRealtime();
        var codecs = new ArrayList<Codec>();
        for (var codec : Configuration.builder().build().codecs()) {
            var subtype = codec.mimeType().toLowerCase(Locale.ROOT);
            if (!subtype.equals("video/ulpfec") && !subtype.startsWith("video/flexfec") && !subtype.equals("video/red")) {
                codecs.add(codec);
            }
        }
        var half = Duration.ofMillis(roundTripMillis).dividedBy(2);
        var lossy = new PathStack(half, 150);
        try (var sender = peer(lossy, codecs); var receiver = peer(new PathStack(half, Integer.MAX_VALUE), codecs)) {
            var track = LocalTrack.video("cam");
            sender.addTransceiver(track, TransceiverInit.of(TransceiverDirection.SENDONLY));
            sender.setLocalDescription(sender.createOffer());
            assertTrue(sender.awaitIceGatheringComplete(Duration.ofSeconds(20)));
            receiver.setRemoteDescription(sender.localDescription().orElseThrow());
            receiver.setLocalDescription(receiver.createAnswer());
            assertTrue(receiver.awaitIceGatheringComplete(Duration.ofSeconds(20)));
            sender.setRemoteDescription(receiver.localDescription().orElseThrow());
            assertTrue(sender.awaitConnectionState(PeerConnectionState.CONNECTED, Duration.ofSeconds(30)));
            var vp8 = receiver.localDescription().orElseThrow().sdp().lines()
                    .filter(line -> line.startsWith("a=rtpmap:") && line.endsWith(" VP8/90000"))
                    .map(line -> Integer.parseInt(line.substring(9, line.indexOf(' ')))).findFirst().orElseThrow();
            var count = new long[1];
            var writer = Thread.ofVirtual().start(() -> {
                var next = System.nanoTime();
                while (!Thread.currentThread().isInterrupted()) {
                    track.write(frame(count[0], 3000, count[0] % 30 == 0));
                    count[0]++;
                    next += 33_000_000L;
                    try {
                        Thread.sleep(Duration.ofNanos(Math.max(0, next - System.nanoTime())));
                    } catch (InterruptedException exception) {
                        return;
                    }
                }
            });
            try {
                // the receiver NACKs at the round trip it measured from the extended reports
                var deadline = System.nanoTime() + Duration.ofSeconds(30).toNanos();
                while (receiver.getStats().all(RemoteOutboundRtpStreamStats.class).stream()
                        .noneMatch(stats -> stats.roundTripTime().isPresent())) {
                    assertTrue(System.nanoTime() < deadline, "the receiver measured no round trip");
                    Thread.sleep(50);
                }
                lossy.dropPayloadType = vp8;
                Thread.sleep(20_000);
                lossy.dropPayloadType = -1;
                Thread.sleep(3L * roundTripMillis);
            } finally {
                writer.interrupt();
                writer.join();
            }
            var inbound = receiver.getStats().all(InboundRtpStreamStats.class).getFirst();
            var outbound = sender.getStats().all(com.github.auties00.parley.stats.OutboundRtpStreamStats.class).getFirst();
            var rtt = receiver.getStats().all(RemoteOutboundRtpStreamStats.class).getFirst().roundTripTime();
            assertTrue(lossy.dropped.get() >= 10, "dropped only " + lossy.dropped.get());
            assertTrue(inbound.nackCount() > 0, "the receiver sent no NACK");
            // each dropped packet is NACKed until it arrives, and one retransmission repairs it
            assertTrue(outbound.retransmittedPacketsSent() * 2 >= lossy.dropped.get(), outbound.retransmittedPacketsSent()
                    + " retransmissions for the " + lossy.dropped.get() + " dropped packets the receiver sent "
                    + inbound.nackCount() + " NACKs for, at a measured round trip of "
                    + (rtt.isPresent() ? String.valueOf(rtt.getAsDouble()) : "none") + " s");
        }
    }
}
