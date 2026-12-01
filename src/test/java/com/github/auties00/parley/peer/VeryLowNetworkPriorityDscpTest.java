package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Priority;
import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.net.InetAddress;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// An encoding's `very-low` network priority marks the transport that carries it with LE (DSCP 1, RFC 8622), the
/// marking RFC 8837 Table 1 assigns to every very low priority flow, not CS1 (DSCP 8), which RFC 8837 section 5 says
/// implementations should replace with LE.
@DisplayName("a very-low network priority marks the transport with the LE DSCP of RFC 8837")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class VeryLowNetworkPriorityDscpTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = MediaKind.class, names = {"AUDIO", "VIDEO"})
    @DisplayName("marks the socket of a very-low priority sender with LE (1)")
    void veryLow(MediaKind kind) throws Exception {
        var network = new MemoryNetworkStack.Network();
        var senderStack = new MemoryNetworkStack(network, List.of(address("10.0.0.1")));
        var receiverStack = new MemoryNetworkStack(network, List.of(address("10.0.0.2")));
        try (var sender = PeerConnection.create(Configuration.builder().networkStack(senderStack)
                .tcpCandidates(false).build());
             var receiver = PeerConnection.create(Configuration.builder().networkStack(receiverStack)
                     .tcpCandidates(false).build())) {
            var track = kind == MediaKind.AUDIO ? LocalTrack.audio("a") : LocalTrack.video("v");
            sender.addTransceiver(track, TransceiverInit.builder()
                    .direction(TransceiverDirection.SENDONLY)
                    .sendEncodings(List.of(Encoding.defaults().withNetworkPriority(Priority.VERY_LOW)))
                    .build());
            sender.setLocalDescription(sender.createOffer());
            assertTrue(sender.awaitIceGatheringComplete(TIMEOUT));
            receiver.setRemoteDescription(sender.localDescription().orElseThrow());
            receiver.setLocalDescription(receiver.createAnswer());
            assertTrue(receiver.awaitIceGatheringComplete(TIMEOUT));
            sender.setRemoteDescription(receiver.localDescription().orElseThrow());
            assertTrue(sender.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var marks = network.trafficClasses().entrySet().stream()
                    .filter(entry -> entry.getKey().getAddress().equals(InetAddress.ofLiteral("10.0.0.1")))
                    .map(Map.Entry::getValue).distinct().toList();
            assertEquals(List.of(1), marks, "the DSCP values the sender's sockets were marked with");
        }
    }
}
