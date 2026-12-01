package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// Before the first negotiation a video sender may send VP9 or AV1, so `addTransceiver` accepts a spatial mode such
/// as `L3T3` (webrtc-svc section 4.2.1: "an error will only result if the requested scalabilityMode value is
/// invalid for any supported codec"). When the answer leaves only VP8, which has no spatial layers, the sender keeps
/// `L3T3`: `getParameters()` returns it, the track's encoder is told to encode VP8 in `L3T3`, and `setParameters`
/// refuses those very parameters (webrtc-svc section 4.2.2, a mode "that cannot be satisfied by any codec in
/// sender.[[SendCodecs]]"). The application can then change nothing (a bitrate cap, an encoding's activity) without
/// also editing a member it never touched, unlike a `codec` member the renegotiation no longer allows, which the
/// sender drops so that `setParameters(getParameters())` works. Section 4.2.3 lets the user agent select another
/// value after the negotiation, and has `getParameters()` return no value that was not successfully set: the sender
/// falls back to `L1T3`, which keeps the temporal layers VP8 can carry.
///
/// @spec https://www.w3.org/TR/webrtc-svc/ Scalable Video Coding (SVC) Extension for WebRTC
@DisplayName("a scalability mode the negotiated codecs cannot satisfy")
class UnsatisfiableScalabilityModeRoundTripTest {
    @Test
    @DisplayName("setParameters(getParameters()) works after an answer that leaves only VP8 for an L3T3 encoding")
    void roundTrip() {
        var offerer = Peers.peer();
        var answerer = Peers.peer(builder -> builder.codecs(List.of(Codec.opus(), Codec.vp8())));
        try {
            var sender = offerer.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.builder()
                    .sendEncodings(List.of(Encoding.defaults().withScalabilityMode("L3T3"))).build()).sender();
            Peers.negotiate(offerer, answerer);
            var negotiated = sender.getParameters().codecs().stream()
                    .map(codec -> codec.codec().name()).distinct().toList();
            assertEquals(List.of("VP8"), negotiated.stream().filter(name -> !name.equalsIgnoreCase("rtx")
                    && !name.equalsIgnoreCase("red") && !name.equalsIgnoreCase("ulpfec")
                    && !name.toLowerCase().startsWith("flexfec")).toList());
            var parameters = sender.getParameters();
            assertEquals(Optional.of("L1T3"), parameters.encodings().getFirst().scalabilityMode(),
                    "the spatial mode VP8 cannot carry falls back to the temporal mode with the same layers");
            assertDoesNotThrow(() -> sender.setParameters(parameters),
                    "setParameters refuses the parameters getParameters returned unchanged, whose encoding keeps "
                            + parameters.encodings().getFirst().scalabilityMode() + " on a sender that can only send "
                            + negotiated);
            var capped = sender.getParameters();
            assertDoesNotThrow(() -> sender.setParameters(capped.withEncodings(List.of(
                            capped.encodings().getFirst().withMaxBitrate(500_000)))),
                    "setParameters refuses a bitrate cap because of a scalability mode the application never edited");
        } finally {
            offerer.pc().close();
            answerer.pc().close();
        }
    }
}
