package com.github.auties00.parley.media;

import com.github.auties00.parley.peer.JsepDescription;
import com.github.auties00.parley.peer.PeerConnection;
import com.github.auties00.parley.peer.TransceiverDirection;
import com.github.auties00.parley.peer.TransceiverInit;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// Covers a `profile-level-id` holding a non-ASCII digit (U+0661 ARABIC-INDIC DIGIT ONE, U+FF21 FULLWIDTH LATIN
/// CAPITAL LETTER A), which [Character#digit(char, int)] accepts but [java.util.HexFormat] does not: it must parse as
/// malformed, never throw out of `tryParse`, `of(Map)` or the answerer's codec matching.
@DisplayName("H.264 profile-level-id with non-ASCII digits")
@Timeout(60)
class H264ProfileLevelIdNonAsciiDigitTest {
    @Test
    @DisplayName("tryParse and of(Map) report a profile-level-id with a non-ASCII digit as malformed")
    void malformedNotThrown() {
        for (var value : new String[]{"42e01١", "42e0Ａf"}) {
            assertEquals(Optional.empty(), assertDoesNotThrow(() -> H264ProfileLevelId.tryParse(value)), value);
            assertEquals(Optional.empty(),
                    assertDoesNotThrow(() -> H264ProfileLevelId.of(Map.of("profile-level-id", value))), value);
        }
    }

    @Test
    @DisplayName("an answerer answers a remote offer whose H.264 profile-level-id carries a non-ASCII digit")
    void remoteOffer() {
        try (var offerer = PeerConnection.create();
             var answerer = PeerConnection.create()) {
            offerer.addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            var offer = offerer.createOffer().sdp();
            var matcher = Pattern.compile("a=fmtp:(\\d+) [^\r\n]*profile-level-id=42e01f").matcher(offer);
            var h264 = matcher.results().findFirst().orElseThrow().group(1);
            var edited = offer.lines().map(line -> line.startsWith("a=fmtp:" + h264 + " ")
                            ? line.replace("profile-level-id=42e01f", "profile-level-id=42e01١") : line)
                    .collect(Collectors.joining("\r\n", "", "\r\n"));
            assertDoesNotThrow(() -> {
                answerer.setRemoteDescription(JsepDescription.offer(edited));
                answerer.createAnswer();
            });
        }
    }
}
