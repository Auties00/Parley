package com.github.auties00.parley.it;

import com.github.auties00.parley.datachannel.DataChannelMessage;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.peer.IceCandidateInit;
import com.github.auties00.parley.peer.JsepDescription;
import com.github.auties00.parley.peer.PeerConnection;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.PeerConnectionState;
import com.github.auties00.parley.peer.SignalingState;
import com.github.auties00.parley.stats.CertificateStats;
import com.github.auties00.parley.stats.TransportStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;

import static com.github.auties00.parley.it.Loopback.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Runs provisional answers over real loopback transports: the transports a provisional answer starts connect with
/// candidates trickled after it, and a final answer from another peer, as sequential forking produces, replaces the
/// DTLS association of the first answerer.
@DisplayName("provisional answers between Parley peers")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class ProvisionalAnswerLoopbackTest {
    /// {@return `sdp` without its candidates and ends of candidates, as a trickling peer sends it}
    private static String withoutCandidates(String sdp) {
        var result = new StringBuilder();
        for (var line : sdp.split("\r\n")) {
            if (!line.startsWith("a=candidate") && !line.startsWith("a=end-of-candidates")) {
                result.append(line).append("\r\n");
            }
        }
        return result.toString();
    }

    /// {@return the candidates `pc` gathers, recorded from now on}
    private static List<IceCandidateInit> candidatesOf(PeerConnection pc) {
        var candidates = new CopyOnWriteArrayList<IceCandidateInit>();
        pc.addListener(event -> {
            if (event instanceof PeerConnectionEvent.IceCandidateGathered(var candidate, var _, var _)) {
                candidates.add(candidate);
            }
        });
        return candidates;
    }

    /// {@return the fingerprint of the certificate `pc` reports under `id`}
    private static String fingerprint(PeerConnection pc, String id) {
        return pc.getStats().all(CertificateStats.class).stream().filter(stats -> stats.id().equals(id))
                .findFirst().orElseThrow().fingerprint();
    }

    @Test
    @DisplayName("connects on a provisional answer with every candidate trickled after it, before the final answer")
    void trickleAfterProvisionalAnswer() throws Exception {
        try (var a = peer(); var b = peer()) {
            var fromA = candidatesOf(a.pc);
            var fromB = candidatesOf(b.pc);
            var channel = a.pc.createDataChannel("chat");
            a.pc.setLocalDescription(a.pc.createOffer());
            var offer = JsepDescription.offer(withoutCandidates(a.gatheredDescription().sdp()));
            b.pc.setRemoteDescription(offer);
            var provisional = b.pc.createAnswer();
            b.pc.setLocalDescription(JsepDescription.pranswer(provisional.sdp()));
            b.gatheredDescription();
            // the offerer's candidates reach the answerer only after it applied its provisional answer
            fromA.forEach(b.pc::addIceCandidate);
            a.pc.setRemoteDescription(JsepDescription.pranswer(withoutCandidates(provisional.sdp())));
            fromB.forEach(a.pc::addIceCandidate);
            assertTrue(fromA.size() > 1 && fromB.size() > 1, "both sides trickled candidates");
            a.awaitState(PeerConnectionState.CONNECTED);
            b.awaitState(PeerConnectionState.CONNECTED);
            assertEquals(SignalingState.HAVE_REMOTE_PRANSWER, a.pc.signalingState());
            assertEquals(SignalingState.HAVE_LOCAL_PRANSWER, b.pc.signalingState());
            assertTrue(channel.awaitOpen(Loopback.TIMEOUT));
            var answer = b.pc.createAnswer();
            b.pc.setLocalDescription(answer);
            a.pc.setRemoteDescription(JsepDescription.answer(withoutCandidates(answer.sdp())));
            assertEquals(PeerConnectionState.CONNECTED, a.pc.connectionState());
            var remote = b.await(PeerConnectionEvent.RemoteDataChannel.class, event -> true).channel();
            channel.send("after the final answer");
            assertEquals("after the final answer",
                    assertInstanceOf(DataChannelMessage.Text.class, remote.receive()).value());
        }
    }

    @Test
    @DisplayName("moves to the peer of the final answer when it differs from the provisional one, with a new DTLS association")
    void forkedFinalAnswer() throws Exception {
        try (var a = peer(); var first = peer(); var second = peer()) {
            var before = a.pc.createDataChannel("before");
            a.pc.addTransceiver(MediaKind.AUDIO);
            a.pc.setLocalDescription(a.pc.createOffer());
            var offer = a.gatheredDescription();
            first.pc.setRemoteDescription(offer);
            first.pc.setLocalDescription(first.pc.createAnswer());
            var firstAnswer = first.gatheredDescription();
            second.pc.setRemoteDescription(offer);
            second.pc.setLocalDescription(second.pc.createAnswer());
            var secondAnswer = second.gatheredDescription();

            a.pc.setRemoteDescription(JsepDescription.pranswer(firstAnswer.sdp()));
            a.awaitState(PeerConnectionState.CONNECTED);
            assertTrue(before.awaitOpen(Loopback.TIMEOUT));
            var firstCertificate = fingerprint(a.pc,
                    a.pc.getStats().all(TransportStats.class).getFirst().remoteCertificateId().orElseThrow());

            a.pc.setRemoteDescription(JsepDescription.answer(secondAnswer.sdp()));
            assertEquals(SignalingState.STABLE, a.pc.signalingState());
            second.awaitState(PeerConnectionState.CONNECTED);
            // the second answerer is another endpoint, with another certificate: the association with the first closes
            assertTrue(before.awaitClosed(Loopback.TIMEOUT));
            var after = a.pc.createDataChannel("after");
            assertTrue(after.awaitOpen(Loopback.TIMEOUT));
            var remote = second.await(PeerConnectionEvent.RemoteDataChannel.class,
                    event -> event.channel().label().equals("after")).channel();
            after.send("to the second answerer");
            assertEquals("to the second answerer",
                    assertInstanceOf(DataChannelMessage.Text.class, remote.receive()).value());
            var secondTransport = second.pc.getStats().all(TransportStats.class).getFirst();
            var certificate = fingerprint(a.pc,
                    a.pc.getStats().all(TransportStats.class).getFirst().remoteCertificateId().orElseThrow());
            assertEquals(fingerprint(second.pc, secondTransport.localCertificateId().orElseThrow()), certificate,
                    "the remote certificate is the one of the description in force");
            assertNotEquals(firstCertificate, certificate);
            assertTrue(a.pc.currentRemoteDescription().orElseThrow().sdp().toUpperCase().contains(certificate
                    .toUpperCase()), "the current remote description carries the peer's fingerprint");
        }
    }
}
