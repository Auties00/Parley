package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// `LocalTrackEvent.EncodingChanged` tells the encoder "the negotiated codec the layer sends, with its clock rate and
/// format parameters", the peer's receive preferences. When a renegotiation keeps the payload types and changes only
/// those parameters (the peer's answer now asks for `stereo=1` and caps `maxaveragebitrate`), the sender's
/// `getParameters()` shows the new format, so the track must raise an `EncodingChanged` carrying it: otherwise the
/// encoder keeps producing for the format of the previous negotiation.
@DisplayName("encoder event after a renegotiation changes a codec's format parameters")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class RenegotiatedFormatParametersEventTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    @Test
    @DisplayName("the track announces the format parameters the peer's new answer asks for")
    void formatParameters() throws Exception {
        var mic = LocalTrack.audio("mic");
        var stop = new AtomicBoolean();
        var writer = Thread.ofVirtual().start(() -> {
            for (var index = 0L; !stop.get(); index++) {
                var payload = new byte[60];
                payload[0] = 0x78;
                mic.write(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(payload), index * 960, true));
                try {
                    Thread.sleep(20);
                } catch (InterruptedException exception) {
                    return;
                }
            }
        });
        var a = peer();
        var b = peer();
        var codecs = new CopyOnWriteArrayList<Optional<Codec>>();
        try (var _ = mic.addListener(event -> {
            if (event instanceof LocalTrackEvent.EncodingChanged changed) {
                codecs.add(changed.codec());
            }
        })) {
            var sender = a.addTrack(mic, "s");
            a.setLocalDescription(a.createOffer());
            assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
            b.setRemoteDescription(a.localDescription().orElseThrow());
            b.setLocalDescription(b.createAnswer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            a.setRemoteDescription(b.localDescription().orElseThrow());
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            Thread.sleep(1000);

            // the peer's next answer keeps every payload type and asks for stereo at no more than 20 kbit/s
            a.setLocalDescription(a.createOffer());
            assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
            b.setRemoteDescription(a.localDescription().orElseThrow());
            b.setLocalDescription(b.createAnswer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            var answer = b.localDescription().orElseThrow().sdp();
            var opus = sender.getParameters().codecs().getFirst();
            assertEquals("audio/opus", opus.codec().mimeType());
            var fmtp = answer.lines().filter(line -> line.startsWith("a=fmtp:" + opus.payloadType() + " "))
                    .findFirst().orElseThrow();
            a.setRemoteDescription(JsepDescription.answer(answer.replace(fmtp,
                    fmtp + ";stereo=1;maxaveragebitrate=20000")));
            Thread.sleep(2000);

            var negotiated = sender.getParameters().codecs().getFirst().codec();
            assertEquals("20000", negotiated.formatParameters().get("maxaveragebitrate"),
                    "the sender's parameters hold the renegotiated format: " + negotiated);
            var announced = codecs.getLast().orElseThrow();
            assertEquals(negotiated.formatParameters(), announced.formatParameters(),
                    "the last EncodingChanged still carries the format parameters of the previous negotiation, "
                            + "while the sender negotiated " + negotiated.formatParameters() + "; "
                            + codecs.size() + " EncodingChanged events in all");
        } finally {
            stop.set(true);
            a.close();
            b.close();
            writer.join(2000);
        }
    }
}
