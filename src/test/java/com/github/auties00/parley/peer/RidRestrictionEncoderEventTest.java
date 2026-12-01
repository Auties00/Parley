package com.github.auties00.parley.peer;

import com.github.auties00.parley.event.EventStream;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.OptionalDouble;
import java.util.concurrent.TimeUnit;
import java.util.function.UnaryOperator;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// An answer's `a=rid recv` restrictions narrow the encodings the media path sends, and `JsepEngine`'s
/// `restrictedEncoding` promises that `max-fps` (and `max-br`) reach the track's encoder through
/// [LocalTrackEvent.EncodingChanged], and that a `pt=` list makes the encoding send the first listed codec. The
/// encoder must be told the encoding and codec the media path actually sends, or it encodes frames the sender drops.
@DisplayName("a=rid restrictions of an answer and the track's encoder")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class RidRestrictionEncoderEventTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer(RemoteTrackMode mode) {
        return PeerConnection.create(Configuration.builder()
                .remoteTrackMode(mode)
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    private static Optional<LocalTrackEvent.EncodingChanged> last(EventStream<LocalTrackEvent> events, String rid)
            throws InterruptedException {
        LocalTrackEvent.EncodingChanged result = null;
        for (var event = events.next(Duration.ZERO); event.isPresent(); event = events.next(Duration.ZERO)) {
            if (event.get() instanceof LocalTrackEvent.EncodingChanged change && change.rid().equals(Optional.of(rid))) {
                result = change;
            }
        }
        return Optional.ofNullable(result);
    }

    private static RtpSender connect(LocalVideoTrack track, PeerConnection a, PeerConnection b,
                                     UnaryOperator<String> munge) throws Exception {
        var transceiver = a.addTransceiver(track, TransceiverInit.builder()
                .direction(TransceiverDirection.SENDONLY)
                .sendEncodings(List.of(Encoding.ofRid("l").withScaleResolutionDownBy(2), Encoding.ofRid("h")))
                .build());
        a.setLocalDescription(a.createOffer());
        assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
        b.setRemoteDescription(a.localDescription().orElseThrow());
        b.setLocalDescription(b.createAnswer());
        assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
        a.setRemoteDescription(JsepDescription.answer(munge.apply(b.localDescription().orElseThrow().sdp())));
        assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (!track.isSending() && System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
        assertTrue(track.isSending());
        // the backend wires the sender on its own thread once the transport connects
        Thread.sleep(500);
        return transceiver.sender();
    }

    @Test
    @DisplayName("max-fps reaches the encoder")
    void maxFps() throws Exception {
        try (var a = peer(RemoteTrackMode.JITTER_BUFFERED); var b = peer(RemoteTrackMode.RAW_PACKETS)) {
            var track = LocalTrack.video("cam");
            var events = track.events();
            var sender = connect(track, a, b, sdp -> sdp.replace("a=rid:h recv", "a=rid:h recv max-fps=15"));
            var media = sender.currentLayers().stream().filter(layer -> layer.rid().equals(Optional.of("h")))
                    .findFirst().orElseThrow().encoding().maxFramerate();
            assertEquals(OptionalDouble.of(15), media, "the media path sends the restricted encoding");
            var change = last(events, "h").orElseThrow();
            assertEquals(OptionalDouble.of(15), change.encoding().maxFramerate(),
                    "the encoder was last told " + change);
        }
    }

    @Test
    @DisplayName("a pt= list reaches the encoder as the codec the layer sends")
    void payloadTypes() throws Exception {
        try (var a = peer(RemoteTrackMode.JITTER_BUFFERED); var b = peer(RemoteTrackMode.RAW_PACKETS)) {
            var track = LocalTrack.video("cam");
            var events = track.events();
            var vp9 = new int[1];
            var sender = connect(track, a, b, sdp -> {
                var matcher = Pattern.compile("a=rtpmap:([0-9]+) VP9/90000").matcher(sdp);
                assertTrue(matcher.find(), sdp);
                vp9[0] = Integer.parseInt(matcher.group(1));
                return sdp.replace("a=rid:h recv", "a=rid:h recv pt=" + vp9[0]);
            });
            var media = sender.currentLayers().stream().filter(layer -> layer.rid().equals(Optional.of("h")))
                    .findFirst().orElseThrow().encoding().codec().orElseThrow();
            assertEquals("VP9", media.name(), "the media path sends VP9 on h");
            var change = last(events, "h").orElseThrow();
            assertEquals(Optional.of("VP9"), change.codec().map(codec -> codec.name()),
                    "the encoder was last told " + change);
        }
    }
}
