package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.RtcpFeedback;
import com.github.auties00.parley.rtp.session.FeedbackMechanism;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Set;
import java.util.regex.Pattern;

import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the RTCP feedback a codec negotiates: the mechanisms of RFC 4585 section 4.2 and an answer that lists
/// feedback the offer did not.
@DisplayName("RTCP feedback negotiation")
class FeedbackNegotiationTest {
    @ParameterizedTest
    @ValueSource(strings = {"sli", "rpsi", "app"})
    @DisplayName("turns on Generic NACK only for a bare nack, never for another nack parameter")
    void nackParameters(String parameter) {
        var entry = new Negotiated.CodecEntry(96, com.github.auties00.parley.media.Codec.vp8(),
                List.of(new RtcpFeedback("nack", Optional.of(parameter))), OptionalInt.empty());
        assertEquals(Set.of(), TransportBackend.feedbackOf(entry));
        var mixed = new Negotiated.CodecEntry(96, entry.codec(), List.of(RtcpFeedback.NACK,
                new RtcpFeedback("nack", Optional.of("pli")), new RtcpFeedback("nack", Optional.of(parameter))),
                OptionalInt.empty());
        assertEquals(Set.of(FeedbackMechanism.NACK, FeedbackMechanism.PLI), TransportBackend.feedbackOf(mixed));
    }

    @Test
    @DisplayName("keeps only the feedback the offer listed when the answer adds some")
    void answerAddsFeedback() {
        var a = peer();
        var b = peer();
        a.pc().addTransceiver(MediaKind.VIDEO);
        var offer = a.pc().createOffer();
        a.pc().setLocalDescription(offer);
        b.pc().setRemoteDescription(offer);
        var answer = b.pc().createAnswer();
        b.pc().setLocalDescription(answer);
        var payloadType = parse(answer).media().getFirst().formats().getFirst();
        var feedbackLines = Pattern.compile("a=rtcp-fb:" + payloadType + " [^\r\n]*\r\n");
        var munged = feedbackLines.matcher(answer.sdp()).replaceAll("");
        munged = munged.replaceFirst("(a=rtpmap:" + payloadType + " [^\r\n]*\r\n)",
                "$1a=rtcp-fb:" + payloadType + " nack sli\r\n");
        assertTrue(munged.contains("nack sli"));
        a.pc().setRemoteDescription(new JsepDescription(JsepType.ANSWER, munged));
        var codec = a.backend().last().media().getFirst().codecs().stream()
                .filter(entry -> String.valueOf(entry.payloadType()).equals(payloadType)).findFirst().orElseThrow();
        assertEquals(List.of(), codec.feedback(), "the offer never listed nack sli, and the answer kept nothing else");
        assertFalse(TransportBackend.feedbackOf(codec).contains(FeedbackMechanism.NACK));
    }
}
