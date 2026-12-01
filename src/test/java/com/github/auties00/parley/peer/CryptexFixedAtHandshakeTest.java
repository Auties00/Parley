package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.stats.InboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 9335 section 4: `a=cryptex` "indicates that the endpoint is capable of receiving RTP packets encrypted with
/// Cryptex", and once both sides wrote it a sender may protect any packet with cryptex. A peer connection that
/// negotiated cryptex on a section must therefore unprotect the cryptex packets of that section, whenever the
/// negotiation that added it completed.
///
/// Here a data channel is negotiated first, then an audio section is offered before ICE has connected. The answerer
/// applies the second negotiation before its DTLS handshake, the offerer only after its own, so the two sides decide
/// cryptex for the transport from different negotiations; the audio the answerer then sends, with header extensions
/// encrypted by cryptex, must still reach the offerer.
@DisplayName("cryptex negotiated by a renegotiation")
@Timeout(value = 90, unit = TimeUnit.SECONDS)
class CryptexFixedAtHandshakeTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    /// {@return `description` without its candidates, so ICE waits until they are added one by one}
    private static JsepDescription withoutCandidates(JsepDescription description) {
        var sdp = Arrays.stream(description.sdp().split("\r\n"))
                .filter(line -> !line.startsWith("a=candidate:") && !line.equals("a=end-of-candidates"))
                .collect(Collectors.joining("\r\n", "", "\r\n"));
        return new JsepDescription(description.type(), sdp);
    }

    /// Hands every candidate of `from`'s local description to `to`, on the first section's transport.
    private static void trickle(PeerConnection from, PeerConnection to) {
        for (var line : from.localDescription().orElseThrow().sdp().split("\r\n")) {
            if (line.startsWith("a=candidate:")) {
                to.addIceCandidate(IceCandidateInit.of(line.substring(2), "0"));
            }
        }
    }

    @Test
    @DisplayName("the offerer receives the cryptex audio of an answerer that applied the audio section first")
    void audioAfterDataChannel() throws Exception {
        try (var offerer = peer(); var answerer = peer()) {
            offerer.createDataChannel("data");
            offerer.setLocalDescription(offerer.createOffer());
            answerer.setRemoteDescription(withoutCandidates(offerer.localDescription().orElseThrow()));
            answerer.setLocalDescription(answerer.createAnswer());
            offerer.setRemoteDescription(withoutCandidates(answerer.localDescription().orElseThrow()));

            // the audio section, offered before ICE connected
            offerer.addTrack(LocalTrack.audio("offerer-mic"), "offerer");
            offerer.setLocalDescription(offerer.createOffer());
            answerer.setRemoteDescription(withoutCandidates(offerer.localDescription().orElseThrow()));
            var mic = LocalTrack.audio("answerer-mic");
            answerer.addTrack(mic, "answerer");
            answerer.setLocalDescription(answerer.createAnswer());
            assertTrue(answerer.localDescription().orElseThrow().sdp().contains("a=cryptex"), "cryptex answered");

            // ICE connects only now: the answerer has applied the audio section, the offerer not yet
            assertTrue(offerer.awaitIceGatheringComplete(TIMEOUT));
            assertTrue(answerer.awaitIceGatheringComplete(TIMEOUT));
            trickle(offerer, answerer);
            trickle(answerer, offerer);
            assertTrue(offerer.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT), "offerer connected");
            assertTrue(answerer.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT), "answerer connected");
            offerer.setRemoteDescription(withoutCandidates(answerer.localDescription().orElseThrow()));

            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (!mic.isSending() && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertTrue(mic.isSending(), "the answerer sends audio");
            long received = 0;
            for (var index = 0; index < 100 && received < 20; index++) {
                mic.write(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(new byte[]{(byte) 0xF8, 1, 2, 3}),
                        index * 960L, true).withCodec(Codec.opus()));
                Thread.sleep(20);
                received = offerer.getStats().all(InboundRtpStreamStats.class).stream()
                        .mapToLong(InboundRtpStreamStats::packetsReceived).sum();
            }
            assertTrue(received >= 20, "the offerer received " + received + " of the answerer's audio packets");
        }
    }
}
