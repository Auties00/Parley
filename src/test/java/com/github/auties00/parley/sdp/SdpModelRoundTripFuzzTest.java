package com.github.auties00.parley.sdp;

import com.github.auties00.parley.fuzz.FuzzInputs;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Fuzzes the hand-built SDP model (`SdpLine`, `MediaDescription`, `SessionDescription`) with tokens holding spaces,
/// tabs, line breaks, equals signs and empty text: whatever constructs must encode to text that parses back to an
/// equal description, so a malformed value is rejected by its constructor rather than written as injected or
/// re-split SDP.
@DisplayName("SDP model round trip")
class SdpModelRoundTripFuzzTest {
    private static final String TOKEN_ALPHABET = "am09/ \t\r\n=";

    // Line values stay wrapped in 'x', because the parser strips whitespace around a line by design
    private static final String VALUE_ALPHABET = "ax9 :\r\n";

    private static final String TYPE_ALPHABET = "avmcbZ1=\n \r";

    @Test
    @DisplayName("parses every description that constructs back to an equal description")
    void roundTrip() {
        var random = FuzzInputs.random(20261128L ^ 0x5D9L);
        var built = 0;
        for (var iteration = 0; iteration < FuzzInputs.iterations(20_000); iteration++) {
            SessionDescription description;
            try {
                description = randomDescription(random);
            } catch (IllegalArgumentException rejected) {
                continue;
            }
            built++;
            var text = description.encode();
            SessionDescription parsed;
            try {
                parsed = SessionDescription.parse(text);
            } catch (SdpFormatException exception) {
                throw new AssertionError("constructed but does not parse: " + escape(text), exception);
            }
            assertEquals(description, parsed, () -> "reads back differently: " + escape(text));
        }
        assertTrue(built > 100, "enough descriptions constructed: " + built);
    }

    @Test
    @DisplayName("rejects malformed m= tokens, line types and m= lines among the lines")
    void rejects() {
        var audio = List.<SdpLine>of();
        assertThrows(IllegalArgumentException.class,
                () -> new MediaDescription("audio\r\na=evil:1", 9, "RTP/AVP", List.of("0"), audio));
        assertThrows(IllegalArgumentException.class,
                () -> new MediaDescription("", 9, "RTP/AVP", List.of("0"), audio));
        assertThrows(IllegalArgumentException.class,
                () -> new MediaDescription("audio", 9, "RTP AVP", List.of("0"), audio));
        assertThrows(IllegalArgumentException.class,
                () -> new MediaDescription("audio", 9, "", List.of("0"), audio));
        assertThrows(IllegalArgumentException.class,
                () -> new MediaDescription("audio", 9, "RTP/AVP", List.of("0 8"), audio));
        assertThrows(IllegalArgumentException.class,
                () -> new MediaDescription("audio", 9, "RTP/AVP", List.of(""), audio));
        assertThrows(IllegalArgumentException.class, () -> new MediaDescription("audio", 9, "RTP/AVP",
                List.of("0"), List.of(new SdpLine('m', "video 9 RTP/AVP 96"))));
        assertThrows(IllegalArgumentException.class, () -> new SdpLine('\n', "x"));
        assertThrows(IllegalArgumentException.class, () -> new SdpLine('=', "x"));
        assertThrows(IllegalArgumentException.class, () -> new SdpLine('A', "x"));
        assertThrows(IllegalArgumentException.class,
                () -> new SessionDescription(List.of(new SdpLine('m', "audio 9 RTP/AVP 0")), List.of()));
        assertThrows(SdpFormatException.class, () -> SessionDescription.parse("v=0\r\nX=1\r\n"));
    }

    @Test
    @DisplayName("splits an m= line on tabs as well as spaces")
    void tabs() throws SdpFormatException {
        var parsed = SessionDescription.parse("v=0\r\nm=audio\t9 RTP/AVP 0\t8\r\n");
        assertEquals(List.of("0", "8"), parsed.media().getFirst().formats());
    }

    private static SessionDescription randomDescription(Random random) {
        var sessionLines = new ArrayList<SdpLine>();
        sessionLines.add(new SdpLine('v', "0"));
        for (var count = random.nextInt(3); count > 0; count--) {
            sessionLines.add(randomLine(random));
        }
        var sections = new ArrayList<MediaDescription>();
        for (var count = random.nextInt(3); count > 0; count--) {
            var formats = new ArrayList<String>();
            for (var formatCount = 1 + random.nextInt(3); formatCount > 0; formatCount--) {
                formats.add(randomToken(random));
            }
            var lines = new ArrayList<SdpLine>();
            for (var lineCount = random.nextInt(3); lineCount > 0; lineCount--) {
                lines.add(randomLine(random));
            }
            sections.add(new MediaDescription(randomToken(random), random.nextInt(4), randomToken(random), formats,
                    lines));
        }
        return new SessionDescription(sessionLines, sections);
    }

    /// {@return a line with a random type character and a value that is valid in about half of the draws}
    private static SdpLine randomLine(Random random) {
        var type = random.nextBoolean() ? 'a' : TYPE_ALPHABET.charAt(random.nextInt(TYPE_ALPHABET.length()));
        var value = new StringBuilder("x");
        for (var length = random.nextInt(4); length > 0; length--) {
            value.append(VALUE_ALPHABET.charAt(random.nextInt(VALUE_ALPHABET.length())));
        }
        return new SdpLine(type, value.append('x').toString());
    }

    /// {@return zero to three characters drawn from the token alphabet, a plain letter in about half of the draws}
    private static String randomToken(Random random) {
        if (random.nextBoolean()) {
            return "a" + random.nextInt(10);
        }
        var builder = new StringBuilder();
        for (var length = random.nextInt(4); length > 0; length--) {
            builder.append(TOKEN_ALPHABET.charAt(random.nextInt(TOKEN_ALPHABET.length())));
        }
        return builder.toString();
    }

    private static String escape(String text) {
        return text.replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t");
    }
}
