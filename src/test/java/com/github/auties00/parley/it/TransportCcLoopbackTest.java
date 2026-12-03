package com.github.auties00.parley.it;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;
import com.github.auties00.parley.peer.JsepDescription;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.PeerConnectionState;
import com.github.auties00.parley.peer.TransceiverDirection;
import com.github.auties00.parley.peer.TransceiverInit;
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
import java.util.concurrent.atomic.AtomicLong;

import static com.github.auties00.parley.it.Loopback.peer;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.assertFrames;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.targetOver;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.videoWriter;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.waitForTarget;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers congestion control over transport-wide feedback between two Parley peers, which negotiate RFC 8888
/// feedback whenever both offer it: a peer that does not offer it, as Chrome and Firefox do not, leaves the
/// transport-cc wiring of the connection to carry the estimate.
@DisplayName("transport-cc congestion control")
@Timeout(value = 180, unit = TimeUnit.SECONDS)
class TransportCcLoopbackTest {
    @Test
    @DisplayName("follows a constrained link with transport-cc feedback when the peer offers no RFC 8888 feedback")
    void constrainedLink() throws Exception {
        var link = LoopbackOnlyStack.create();
        var feedback = new FeedbackCountingStack(LoopbackOnlyStack.create());
        try (var a = peer(builder -> builder.networkStack(link)); var b = peer(builder -> builder.networkStack(feedback))) {
            var track = LocalTrack.video("cam");
            a.pc.addTransceiver(track, TransceiverInit.of(TransceiverDirection.SENDONLY));
            a.pc.setLocalDescription(a.pc.createOffer());
            var offer = a.gatheredDescription().sdp();
            assertTrue(offer.contains("ack ccfb"), "Parley offers RFC 8888 feedback");
            b.pc.setRemoteDescription(JsepDescription.offer(offer.replaceAll("a=rtcp-fb:(\\d+|\\*) ack ccfb\r\n", "")));
            b.pc.setLocalDescription(b.pc.createAnswer());
            var answer = b.gatheredDescription();
            assertTrue(answer.sdp().contains("transport-cc"), "the answer keeps transport-cc");
            assertFalse(answer.sdp().contains("ack ccfb"), "and has no RFC 8888 feedback");
            a.pc.setRemoteDescription(answer);
            a.awaitState(PeerConnectionState.CONNECTED);
            b.awaitState(PeerConnectionState.CONNECTED);
            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            try (var _ = videoWriter(track, 6000, List.of())) {
                assertFrames(remote, 15);
                var rampUp = waitForTarget(track, target -> target > 600_000);
                assertTrue(rampUp > 600_000, "the target rose to " + rampUp);
                assertTrue(feedback.transportCc() > 0, "the receiver sends transport-cc feedback");
                link.setBandwidth(300_000, Duration.ofMillis(300));
                var constrained = waitForTarget(track, target -> target <= 300_000);
                assertTrue(constrained <= 300_000, "the target fell only to " + constrained + " on a 300 kbps link");
                var settled = targetOver(track, Duration.ofSeconds(4));
                assertTrue(settled.mean() <= 330_000, "the target settled at a mean of " + settled.mean()
                        + " bps on a 300 kbps link");
                link.setBandwidth(0, Duration.ZERO);
                var recovered = waitForTarget(track, target -> target > 600_000);
                assertTrue(recovered > 600_000, "the target rose from " + constrained + " to only " + recovered);
            }
            assertEquals(0, feedback.congestionControl(), "no RFC 8888 feedback was sent");
        }
    }

    /// A stack that counts the reduced-size RTCP feedback packets its endpoints send by format, from the RTCP
    /// header SRTCP leaves in the clear: transport-cc is payload type 205 with format 15, RFC 8888 feedback the same
    /// payload type with format 11.
    private static final class FeedbackCountingStack implements NetworkStack {
        private final NetworkStack delegate;
        private final AtomicLong transportCc = new AtomicLong();
        private final AtomicLong congestionControl = new AtomicLong();

        FeedbackCountingStack(NetworkStack delegate) {
            this.delegate = delegate;
        }

        /// {@return the transport-cc packets sent}
        long transportCc() {
            return transportCc.get();
        }

        /// {@return the RFC 8888 packets sent}
        long congestionControl() {
            return congestionControl.get();
        }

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
                    if (datagram.remaining() >= 8 && (datagram.get(start + 1) & 0xFF) == 205
                            && (datagram.get(start) & 0xC0) == 0x80) {
                        switch (datagram.get(start) & 0x1F) {
                            case 15 -> transportCc.incrementAndGet();
                            case 11 -> congestionControl.incrementAndGet();
                            default -> {
                            }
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
        public ThreadFactory threadFactory() {
            return delegate.threadFactory();
        }

        @Override
        public List<InetAddress> resolve(String hostName) throws IOException {
            return delegate.resolve(hostName);
        }
    }
}
