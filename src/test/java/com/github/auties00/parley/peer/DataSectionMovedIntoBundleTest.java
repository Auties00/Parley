package com.github.auties00.parley.peer;

import com.github.auties00.parley.datachannel.DataChannel;
import com.github.auties00.parley.datachannel.DataChannelMessage;
import com.github.auties00.parley.datachannel.DataChannelState;
import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.stats.TransportStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A data section negotiated on a transport of its own (the first answer did not bundle) that a later offer and answer
/// move into the BUNDLE group keeps its SCTP association and its channels: RFC 8841 manages the association
/// independently of the DTLS association under it, so retiring the section's old transport must not abort it.
@DisplayName("a data section moved into the BUNDLE group by a renegotiation")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class DataSectionMovedIntoBundleTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    /// {@return `sdp` as a peer without BUNDLE writes it: without its group}
    private static String withoutGroup(String sdp) {
        return String.join("\r\n", sdp.lines().filter(line -> !line.startsWith("a=group:BUNDLE")).toList()) + "\r\n";
    }

    private static JsepDescription gathered(PeerConnection pc) throws InterruptedException {
        assertTrue(pc.awaitIceGatheringComplete(TIMEOUT), "gathering did not complete");
        return pc.localDescription().orElseThrow();
    }

    /// Two connections whose first exchange gives audio and data a transport each, with one channel open on them.
    private record Call(PeerConnection offerer, PeerConnection answerer, DataChannel channel, DataChannel remote,
                        LinkedBlockingQueue<DataChannel> remoteChannels) implements AutoCloseable {
        static Call unbundled() throws Exception {
            var network = new MemoryNetworkStack.Network();
            var offerer = PeerConnection.create(Configuration.builder()
                    .networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.1"))))
                    .tcpCandidates(false).bundlePolicy(BundlePolicy.MAX_COMPAT).build());
            var answerer = PeerConnection.create(Configuration.builder()
                    .networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.2"))))
                    .tcpCandidates(false).build());
            var remoteChannels = new LinkedBlockingQueue<DataChannel>();
            answerer.addListener(event -> {
                if (event instanceof PeerConnectionEvent.RemoteDataChannel(var channel)) {
                    remoteChannels.add(channel);
                }
            });
            offerer.addTrack(LocalTrack.audio("mic"), "s");
            var channel = offerer.createDataChannel("chat");
            offerer.setLocalDescription(offerer.createOffer());
            answerer.setRemoteDescription(JsepDescription.offer(withoutGroup(gathered(offerer).sdp())));
            answerer.setLocalDescription(answerer.createAnswer());
            offerer.setRemoteDescription(gathered(answerer));
            assertTrue(offerer.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            assertTrue(answerer.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            assertEquals(2, offerer.getStats().all(TransportStats.class).size(), "one transport per section");
            assertTrue(channel.awaitOpen(TIMEOUT), "the channel did not open");
            var remote = remoteChannels.poll(TIMEOUT.toSeconds(), TimeUnit.SECONDS);
            assertNotNull(remote, "the answerer saw no channel");
            return new Call(offerer, answerer, channel, remote, remoteChannels);
        }

        /// Runs an unmunged offer and answer, which accepts BUNDLE and moves the data section onto the audio
        /// section's transport, with `signalingDelay` between the answerer applying its answer and the offerer
        /// applying it.
        void bundle(Duration signalingDelay) throws InterruptedException {
            offerer.setLocalDescription(offerer.createOffer());
            answerer.setRemoteDescription(gathered(offerer));
            answerer.setLocalDescription(answerer.createAnswer());
            var answer = gathered(answerer);
            assertTrue(answer.sdp().contains("a=group:BUNDLE 0 1"), "the answer did not accept BUNDLE");
            Thread.sleep(signalingDelay.toMillis());
            offerer.setRemoteDescription(answer);
        }

        /// Checks that `from` reaches `to` with a message.
        static void exchanges(DataChannel from, DataChannel to, String text) throws Exception {
            from.send(text);
            assertEquals(new DataChannelMessage.Text(text), to.receive(TIMEOUT).orElseThrow());
        }

        @Override
        public void close() {
            offerer.close();
            answerer.close();
        }
    }

    @Test
    @DisplayName("keeps the channel opened before it, which carries messages both ways afterwards")
    void channelSurvives() throws Exception {
        try (var call = Call.unbundled()) {
            Call.exchanges(call.channel(), call.remote(), "before");
            call.bundle(Duration.ZERO);
            // long enough for a retired transport's closing to reach the association
            Thread.sleep(2000);
            assertEquals(DataChannelState.OPEN, call.channel().readyState(), "the offerer's channel");
            assertEquals(DataChannelState.OPEN, call.remote().readyState(), "the answerer's channel");
            Call.exchanges(call.channel(), call.remote(), "after");
            Call.exchanges(call.remote(), call.channel(), "back");
        }
    }

    @Test
    @DisplayName("keeps the channel open while it carries traffic and the answerer retires the old transport first")
    void channelSurvivesTrafficWhileAnswerTravels() throws Exception {
        try (var call = Call.unbundled()) {
            var sending = new AtomicBoolean(true);
            var failure = new AtomicReference<Exception>();
            var sender = Thread.ofVirtual().start(() -> {
                for (var i = 0; sending.get(); i++) {
                    try {
                        call.channel().send("o" + i);
                        call.remote().send("a" + i);
                        Thread.sleep(5);
                    } catch (Exception exception) {
                        failure.set(exception);
                        return;
                    }
                }
            });
            call.bundle(Duration.ofMillis(500));
            Thread.sleep(500);
            sending.set(false);
            sender.join();
            assertNull(failure.get(), "a send failed while the data section moved");
            assertEquals(DataChannelState.OPEN, call.channel().readyState(), "the offerer's channel");
            assertEquals(DataChannelState.OPEN, call.remote().readyState(), "the answerer's channel");
        }
    }

    @Test
    @DisplayName("opens a channel created after it")
    void freshChannelOpens() throws Exception {
        try (var call = Call.unbundled()) {
            call.bundle(Duration.ZERO);
            var fresh = call.offerer().createDataChannel("fresh");
            assertTrue(fresh.awaitOpen(TIMEOUT), "the channel created afterwards did not open: " + fresh);
            var remote = call.remoteChannels().poll(TIMEOUT.toSeconds(), TimeUnit.SECONDS);
            assertNotNull(remote, "the answerer never saw the channel");
            assertEquals("fresh", remote.label());
            Call.exchanges(fresh, remote, "hello");
        }
    }
}
