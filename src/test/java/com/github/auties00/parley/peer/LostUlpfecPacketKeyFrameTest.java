package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;
import com.github.auties00.parley.stats.InboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// With the default configuration a video section negotiates RED and ULPFEC, so each frame is followed by a ULPFEC
/// packet on the media SSRC, in the media sequence space. The sender never keeps FEC packets for retransmission, so a
/// lost one is NACKed up to the retry limit and then given up; giving it up must not ask for a key frame, since the
/// packet protected nothing that was lost. The test drops one datagram: the first one of the video SSRC that follows
/// a packet with the marker bit, which is the frame's ULPFEC packet (FEC is built at the end of each frame and queued
/// behind its media packets); the control drops the same position with FEC off.
@DisplayName("loss of one ULPFEC packet")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class LostUlpfecPacketKeyFrameTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    /// A loopback stack whose endpoints drop, once armed, the first RTP datagram that follows a marker packet of the
    /// same SSRC.
    private static final class DropAfterMarkerStack implements NetworkStack {
        private final LoopbackStack delegate = new LoopbackStack();
        final AtomicBoolean armed = new AtomicBoolean();
        final AtomicInteger dropped = new AtomicInteger();
        private volatile long markedSsrc = -1;

        @Override
        public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
            var endpoint = delegate.bindUdp(local);
            return new DatagramEndpoint() {
                @Override
                public InetSocketAddress localAddress() {
                    return endpoint.localAddress();
                }

                @Override
                public void send(ByteBuffer datagram, InetSocketAddress remote) throws IOException {
                    var start = datagram.position();
                    if (datagram.remaining() >= 12) {
                        var first = datagram.get(start) & 0xff;
                        var second = datagram.get(start + 1) & 0xff;
                        var type = second & 0x7f;
                        if (first >= 128 && first <= 191 && (type < 64 || type > 95)) {
                            var ssrc = Integer.toUnsignedLong(datagram.getInt(start + 8));
                            if (armed.get() && ssrc == markedSsrc && dropped.get() == 0) {
                                dropped.incrementAndGet();
                                return;
                            }
                            markedSsrc = (second & 0x80) != 0 && datagram.remaining() > 300 ? ssrc : -1;
                        }
                    }
                    endpoint.send(datagram, remote);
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
            return delegate.interfaceAddresses();
        }

        @Override
        public List<InetAddress> resolve(String hostName) throws IOException {
            return delegate.resolve(hostName);
        }

        @Override
        public ThreadFactory threadFactory() {
            return delegate.threadFactory();
        }
    }

    private static PeerConnection peer(NetworkStack stack) {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(stack)
                .build());
    }

    private static InboundRtpStreamStats inbound(PeerConnection connection) {
        return connection.getStats().all(InboundRtpStreamStats.class).getFirst();
    }

    @Test
    @DisplayName("asks for no key frame")
    void noKeyFrameRequest() throws Exception {
        run(true);
    }

    @Test
    @DisplayName("control: without RED and ULPFEC the lost packet (the next frame's first) is retransmitted, no key frame")
    void controlWithoutFec() throws Exception {
        run(false);
    }

    private void run(boolean fec) throws Exception {
        var stack = new DropAfterMarkerStack();
        var video = LocalTrack.video("v");
        var keyFrameWanted = new AtomicBoolean();
        video.addListener(event -> {
            if (event instanceof LocalTrackEvent.KeyFrameRequested) {
                keyFrameWanted.set(true);
            }
        });
        var stop = new AtomicBoolean();
        var writer = Thread.ofPlatform().start(() -> {
            var start = System.nanoTime();
            for (var index = 0; !stop.get(); index++) {
                var wait = start + index * 33_333_333L - System.nanoTime();
                if (wait > 0) {
                    try {
                        Thread.sleep(Duration.ofNanos(wait));
                    } catch (InterruptedException exception) {
                        return;
                    }
                }
                var key = index == 0 || keyFrameWanted.getAndSet(false);
                var data = new byte[key ? 6000 : 2500];
                data[0] = (byte) (key ? 0x10 : 0x11);
                try {
                    video.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(data), index * 3000L, key));
                } catch (IllegalStateException ended) {
                    return;
                }
            }
        });
        var a = peer(stack);
        var b = peer(new LoopbackStack());
        try {
            a.addTrack(video, "s");
            if (!fec) {
                a.getTransceivers().getFirst().setCodecPreferences(a.getCapabilities(MediaKind.VIDEO).codecs().stream()
                        .filter(codec -> codec.name().equalsIgnoreCase("VP8") || codec.name().equalsIgnoreCase("rtx"))
                        .toList());
            }
            a.setLocalDescription(a.createOffer());
            assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
            b.setRemoteDescription(a.localDescription().orElseThrow());
            b.setLocalDescription(b.createAnswer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            a.setRemoteDescription(b.localDescription().orElseThrow());
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            // Past the start-up key frame requests
            Thread.sleep(3000);
            var before = inbound(b);
            stack.armed.set(true);
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (stack.dropped.get() == 0 && System.nanoTime() < deadline) {
                Thread.sleep(5);
            }
            assertEquals(1, stack.dropped.get(), "no packet was dropped");
            Thread.sleep(4000);
            var after = inbound(b);
            assertEquals(before.pliCount().orElseThrow() + before.firCount().orElseThrow(),
                    after.pliCount().orElseThrow() + after.firCount().orElseThrow(),
                    "one lost FEC packet made the receiver ask for a key frame; NACKs sent for it: "
                            + (after.nackCount() - before.nackCount()) + ", fecPacketsReceived "
                            + after.fecPacketsReceived());
        } finally {
            stop.set(true);
            a.close();
            b.close();
            writer.join(2000);
        }
    }
}
