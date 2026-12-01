package com.github.auties00.parley.peer;

import com.github.auties00.parley.dtls.DtlsState;
import com.github.auties00.parley.ice.IceTransportState;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers webrtc-pc state rules of the connection's objects: negotiation needed for a stopped transceiver whose
/// section is still live, the conditions of `canInsertDTMF`, the first encoding's target bitrate, the wait for ICE
/// gathering on a description with nothing to gather, and the pending and current descriptions.
@DisplayName("peer state rules")
class PeerStateRulesTest {
    @Test
    @DisplayName("needs negotiation when a rolled-back remote offer stopped a transceiver whose section is still live")
    void stoppedLiveSection() {
        var a = peer();
        var b = peer();
        a.pc().addTrack(LocalTrack.audio("a1"), "sa");
        negotiate(a, b);
        b.drain();
        a.pc().getTransceivers().getFirst().stop();
        var offer = a.pc().createOffer();
        a.pc().setLocalDescription(offer);
        b.pc().setRemoteDescription(offer);
        var transceiver = b.pc().getTransceivers().getFirst();
        assertEquals(TransceiverDirection.STOPPED, transceiver.direction());
        b.drain();
        b.pc().setLocalDescription(JsepDescription.rollback());
        assertEquals(SignalingState.STABLE, b.pc().signalingState());
        assertEquals(1, b.count(PeerConnectionEvent.NegotiationNeeded.class));
        assertTrue(b.pc().createOffer().sdp().contains("m=audio 0 "), "the next offer rejects the section");
    }

    @Test
    @DisplayName("keeps the pending and current descriptions apart across offer, provisional answer, answer and both rollbacks")
    void pendingAndCurrentDescriptions() {
        var a = peer();
        var b = peer();
        a.pc().addTrack(LocalTrack.audio("mic"), List.of());
        var offer = a.pc().createOffer();
        a.pc().setLocalDescription(offer);
        assertDescriptions(a.pc(), Optional.of(JsepType.OFFER), Optional.empty(), Optional.empty(), Optional.empty());
        b.pc().setRemoteDescription(offer);
        assertDescriptions(b.pc(), Optional.empty(), Optional.empty(), Optional.of(JsepType.OFFER), Optional.empty());
        var answer = b.pc().createAnswer();
        b.pc().setLocalDescription(JsepDescription.pranswer(answer.sdp()));
        assertDescriptions(b.pc(), Optional.of(JsepType.PRANSWER), Optional.empty(), Optional.of(JsepType.OFFER),
                Optional.empty());
        a.pc().setRemoteDescription(JsepDescription.pranswer(answer.sdp()));
        assertDescriptions(a.pc(), Optional.of(JsepType.OFFER), Optional.empty(), Optional.of(JsepType.PRANSWER),
                Optional.empty());
        b.pc().setLocalDescription(answer);
        assertDescriptions(b.pc(), Optional.empty(), Optional.of(JsepType.ANSWER), Optional.empty(),
                Optional.of(JsepType.OFFER));
        a.pc().setRemoteDescription(answer);
        assertDescriptions(a.pc(), Optional.empty(), Optional.of(JsepType.OFFER), Optional.empty(),
                Optional.of(JsepType.ANSWER));
        var current = a.pc().currentLocalDescription();
        a.pc().setLocalDescription(a.pc().createOffer());
        assertDescriptions(a.pc(), Optional.of(JsepType.OFFER), Optional.of(JsepType.OFFER), Optional.empty(),
                Optional.of(JsepType.ANSWER));
        assertEquals(current, a.pc().currentLocalDescription(), "a new offer leaves the current one");
        a.pc().setLocalDescription(JsepDescription.rollback());
        assertDescriptions(a.pc(), Optional.empty(), Optional.of(JsepType.OFFER), Optional.empty(),
                Optional.of(JsepType.ANSWER));
        assertEquals(current, a.pc().localDescription(), "the rollback restores the current offer");
        var remoteCurrent = a.pc().currentRemoteDescription();
        var reverse = b.pc().createOffer();
        b.pc().setLocalDescription(reverse);
        a.pc().setRemoteDescription(reverse);
        assertDescriptions(a.pc(), Optional.empty(), Optional.of(JsepType.OFFER), Optional.of(JsepType.OFFER),
                Optional.of(JsepType.ANSWER));
        assertEquals(a.pc().pendingRemoteDescription(), a.pc().remoteDescription());
        a.pc().setRemoteDescription(JsepDescription.rollback());
        assertDescriptions(a.pc(), Optional.empty(), Optional.of(JsepType.OFFER), Optional.empty(),
                Optional.of(JsepType.ANSWER));
        assertEquals(remoteCurrent, a.pc().remoteDescription(), "the rollback restores the current answer");
        assertEquals(SignalingState.STABLE, a.pc().signalingState());
    }

    /// Asserts the types of a connection's pending and current descriptions, and that its local and remote
    /// descriptions are the pending one when there is one, else the current one.
    private static void assertDescriptions(PeerConnection pc, Optional<JsepType> pendingLocal,
                                           Optional<JsepType> currentLocal, Optional<JsepType> pendingRemote,
                                           Optional<JsepType> currentRemote) {
        assertEquals(pendingLocal, pc.pendingLocalDescription().map(JsepDescription::type), "pending local");
        assertEquals(currentLocal, pc.currentLocalDescription().map(JsepDescription::type), "current local");
        assertEquals(pendingRemote, pc.pendingRemoteDescription().map(JsepDescription::type), "pending remote");
        assertEquals(currentRemote, pc.currentRemoteDescription().map(JsepDescription::type), "current remote");
        assertEquals(pc.pendingLocalDescription().or(pc::currentLocalDescription), pc.localDescription());
        assertEquals(pc.pendingRemoteDescription().or(pc::currentRemoteDescription), pc.remoteDescription());
    }

    @Test
    @DisplayName("refuses DTMF without a track or with the first encoding inactive")
    void dtmfConditions() {
        var a = peer();
        var sender = a.pc().addTrack(LocalTrack.audio("mic"), List.of());
        negotiate(a, peer());
        Peers.connected(a);
        var dtmf = sender.dtmf().orElseThrow();
        assertTrue(dtmf.canInsertDtmf());
        var parameters = sender.getParameters();
        sender.setParameters(parameters.withEncodings(List.of(parameters.encodings().getFirst().withActive(false))));
        assertFalse(dtmf.canInsertDtmf(), "an inactive first encoding");
        assertThrows(InvalidStateException.class, () -> dtmf.insertDtmf("1"));
        var active = sender.getParameters();
        sender.setParameters(active.withEncodings(List.of(active.encodings().getFirst().withActive(true))));
        assertTrue(dtmf.canInsertDtmf());
        sender.clearTrack();
        assertFalse(dtmf.canInsertDtmf(), "no track");
        assertThrows(InvalidStateException.class, () -> dtmf.insertDtmf("1"));
    }

    @Test
    @DisplayName("reports the first encoding's target bitrate whatever the hash order of the rids")
    void firstEncodingTarget() {
        var a = peer();
        var track = LocalTrack.video("cam");
        var init = TransceiverInit.builder().sendEncodings(List.of(Encoding.ofRid("f"), Encoding.ofRid("h"),
                Encoding.ofRid("q"))).build();
        var sender = a.pc().addTransceiver(track, init).sender();
        track.updateTargetBitrate(sender, Optional.of("q"), 625_000);
        track.updateTargetBitrate(sender, Optional.of("h"), 2_500_000);
        assertEquals(OptionalLong.of(2_500_000), track.targetBitrate(), "f has no target yet");
        track.updateTargetBitrate(sender, Optional.of("f"), 6_875_000);
        assertEquals(OptionalLong.of(6_875_000), track.targetBitrate());
        assertEquals(OptionalLong.of(625_000), track.targetBitrate("q"));
    }

    @Test
    @DisplayName("returns at once from the gathering wait when the local description has nothing to gather")
    void nothingToGather() throws InterruptedException {
        var a = peer();
        a.pc().setLocalDescription(a.pc().createOffer());
        var start = System.nanoTime();
        assertTrue(a.pc().awaitIceGatheringComplete(Duration.ofSeconds(5)));
        assertTrue(System.nanoTime() - start < Duration.ofSeconds(2).toNanos());
        var b = peer();
        b.pc().addTrack(LocalTrack.audio("mic"), List.of());
        b.pc().setLocalDescription(b.pc().createOffer());
        assertFalse(b.pc().awaitIceGatheringComplete(Duration.ofMillis(200)), "a transport that never gathers");
    }

    /// Runs one exchange whose answer drops the BUNDLE group, as a peer that does not bundle answers.
    private static void negotiateUnbundled(Peers.Peer offerer, Peers.Peer answerer) {
        var offer = offerer.pc().createOffer();
        offerer.pc().setLocalDescription(offer);
        answerer.pc().setRemoteDescription(offer);
        var answer = answerer.pc().createAnswer();
        answerer.pc().setLocalDescription(answer);
        offerer.pc().setRemoteDescription(JsepDescription.answer(answer.sdp()
                .replaceAll("a=group:BUNDLE[^\r\n]*\r\n", "")));
    }

    @Test
    @DisplayName("leaves FAILED once an answer retires the only transport whose connect failed")
    void retiredFailedTransport() throws Exception {
        var a = peer(builder -> builder.bundlePolicy(BundlePolicy.MAX_COMPAT));
        var b = peer(builder -> builder.bundlePolicy(BundlePolicy.MAX_COMPAT));
        a.pc().addTrack(LocalTrack.audio("mic"), List.of());
        a.pc().addTrack(LocalTrack.video("cam"), List.of());
        negotiateUnbundled(a, b);
        var transports = a.backend().last().transports().stream().map(Negotiated.Transport::id).toList();
        assertEquals(List.of("0", "1"), transports, "one transport per section");
        var listener = a.backend().listener;
        listener.onIceState("0", IceTransportState.CONNECTED);
        listener.onDtlsState("0", DtlsState.CONNECTED);
        // The video transport's DTLS connect times out
        listener.onTransportFailed("1");
        assertEquals(PeerConnectionState.FAILED, a.pc().connectionState());
        a.pc().getTransceivers().stream().filter(transceiver -> transceiver.mid().equals(Optional.of("1")))
                .findFirst().orElseThrow().stop();
        negotiateUnbundled(a, b);
        assertEquals(List.of("0"), a.backend().last().transports().stream().map(Negotiated.Transport::id).toList(),
                "the answer retired the video transport");
        assertEquals(PeerConnectionState.CONNECTED, a.pc().connectionState());
        assertTrue(a.pc().awaitConnectionState(PeerConnectionState.CONNECTED, Duration.ZERO));
    }

    @Test
    @DisplayName("refuses DTMF unless the connection is connected, and keeps playing queued tones once it leaves connected")
    void dtmfConnectionState() throws Exception {
        var a = peer();
        var sender = a.pc().addTrack(LocalTrack.audio("mic"), List.of());
        negotiate(a, peer());
        var dtmf = sender.dtmf().orElseThrow();
        var transport = a.backend().last().transports().getFirst().id();
        var listener = a.backend().listener;
        assertEquals(PeerConnectionState.NEW, a.pc().connectionState());
        assertFalse(dtmf.canInsertDtmf(), "a connection that is not connected yet");
        assertThrows(InvalidStateException.class, () -> dtmf.insertDtmf("1"));
        listener.onIceState(transport, IceTransportState.CHECKING);
        assertEquals(PeerConnectionState.CONNECTING, a.pc().connectionState());
        assertFalse(dtmf.canInsertDtmf(), "a connecting connection");
        Peers.connected(a);
        assertTrue(dtmf.canInsertDtmf());
        var played = new java.util.concurrent.CopyOnWriteArrayList<Character>();
        var first = new java.util.concurrent.CountDownLatch(1);
        dtmf.setSink((tone, duration) -> {
            played.add(tone);
            first.countDown();
            Thread.sleep(duration);
        });
        try (var events = dtmf.events()) {
            dtmf.insertDtmf("123456", Duration.ofMillis(100), Duration.ofMillis(100));
            assertTrue(first.await(5, java.util.concurrent.TimeUnit.SECONDS));
            listener.onIceState(transport, IceTransportState.DISCONNECTED);
            assertFalse(dtmf.canInsertDtmf(), "a disconnected connection");
            assertThrows(InvalidStateException.class, () -> dtmf.insertDtmf("7"));
            var last = Optional.<Character>of('?');
            var deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(5);
            while (last.isPresent() && System.nanoTime() < deadline) {
                var change = events.next(Duration.ofMillis(200));
                if (change.isPresent()) {
                    last = change.get().tone();
                }
            }
            assertEquals(Optional.empty(), last, "the final tone change is raised");
            assertEquals("", dtmf.toneBuffer(), "every queued tone was played");
            // webrtc-pc stops the playout only for a stopping or non-sending transceiver
            assertEquals(List.of('1', '2', '3', '4', '5', '6'), played);
        }
        listener.onIceState(transport, IceTransportState.CONNECTED);
        assertTrue(dtmf.canInsertDtmf());
        listener.onDtlsState(transport, DtlsState.FAILED);
        assertFalse(dtmf.canInsertDtmf(), "a failed connection");
    }

    @Test
    @DisplayName("refuses the implicit setLocalDescription in have-remote-pranswer, leaving the state as it was")
    void implicitLocalDescriptionAfterRemotePranswer() {
        var a = peer();
        var b = peer();
        a.pc().addTrack(LocalTrack.audio("mic"), List.of());
        var offer = a.pc().createOffer();
        a.pc().setLocalDescription(offer);
        b.pc().setRemoteDescription(offer);
        a.pc().setRemoteDescription(JsepDescription.pranswer(b.pc().createAnswer().sdp()));
        assertEquals(SignalingState.HAVE_REMOTE_PRANSWER, a.pc().signalingState());
        assertThrows(InvalidStateException.class, () -> a.pc().setLocalDescription());
        assertEquals(SignalingState.HAVE_REMOTE_PRANSWER, a.pc().signalingState());
    }
}
