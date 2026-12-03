package com.github.auties00.parley.it;

import com.github.auties00.parley.dtls.DtlsState;
import com.github.auties00.parley.peer.BundlePolicy;
import com.github.auties00.parley.peer.JsepDescription;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.PeerConnectionState;
import com.github.auties00.parley.stats.TransportStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.List;
import java.util.concurrent.TimeUnit;

import static com.github.auties00.parley.it.Loopback.connect;
import static com.github.auties00.parley.it.Loopback.peer;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.assertDataFlows;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.assertFrames;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.audioWriter;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.videoWriter;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// Runs audio, video and a data channel over one transport per section: an offer under `MAX_COMPAT` or `BALANCED`
/// whose BUNDLE group the answerer never sees, as against a peer without BUNDLE. Each section then has its own ICE
/// agent, DTLS handshake and SRTP keys, and its own transport statistics. Every policy still offers the group, so an
/// answerer that accepts it bundles every section, `MAX_COMPAT` included.
@DisplayName("unbundled transports")
@Timeout(value = 180, unit = TimeUnit.SECONDS)
class BundlePolicyTest {
    /// {@return the offer as a peer without BUNDLE reads it: without its group}
    private static String withoutGroup(String sdp) {
        var lines = sdp.lines().filter(line -> !line.startsWith("a=group:BUNDLE")).toList();
        return String.join("\r\n", lines) + "\r\n";
    }

    @ParameterizedTest
    @EnumSource(value = BundlePolicy.class, names = {"MAX_COMPAT", "BALANCED"})
    @DisplayName("carries audio, video and data on three transports, each with its own statistics")
    void threeTransports(BundlePolicy policy) throws Exception {
        try (var a = peer(builder -> builder.bundlePolicy(policy)); var b = peer()) {
            var audio = LocalTrack.audio("mic");
            var video = LocalTrack.video("cam");
            a.pc.addTrack(audio, List.of("s"));
            a.pc.addTrack(video, List.of("s"));
            var channel = a.pc.createDataChannel("unbundled");
            a.pc.setLocalDescription(a.pc.createOffer());
            var offer = a.gatheredDescription();
            b.pc.setRemoteDescription(JsepDescription.offer(withoutGroup(offer.sdp())));
            b.pc.setLocalDescription(b.pc.createAnswer());
            a.pc.setRemoteDescription(b.gatheredDescription());
            a.awaitState(PeerConnectionState.CONNECTED);
            b.awaitState(PeerConnectionState.CONNECTED);
            assertEquals(3, a.pc.getStats().all(TransportStats.class).size(), "one transport per section");
            assertEquals(3, b.pc.getStats().all(TransportStats.class).size(), "one transport per section");
            assertDataFlows(a, b, channel);
            var tracks = b.events.stream().filter(PeerConnectionEvent.Track.class::isInstance)
                    .map(event -> ((PeerConnectionEvent.Track) event).receiver().track()).toList();
            assertEquals(2, tracks.size());
            try (var _ = audioWriter(audio); var _ = videoWriter(video, 1000, List.of())) {
                for (var track : tracks) {
                    assertFrames(track, 10);
                }
            }
            assertEquals(3, a.pc.getStats().all(TransportStats.class).stream()
                    .filter(stats -> stats.dtlsState() == DtlsState.CONNECTED).count(),
                    "each transport ran its own handshake");
        }
    }

    @Test
    @DisplayName("bundles every section of a MAX_COMPAT offer when the answerer accepts the group")
    void maxCompatAccepted() throws Exception {
        try (var a = peer(builder -> builder.bundlePolicy(BundlePolicy.MAX_COMPAT)); var b = peer()) {
            a.pc.addTrack(LocalTrack.audio("mic"), List.of("s"));
            a.pc.addTrack(LocalTrack.video("cam"), List.of("s"));
            a.pc.createDataChannel("bundled");
            connect(a, b);
            assertEquals(1, a.pc.getStats().all(TransportStats.class).size());
        }
    }
}
