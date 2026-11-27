package com.github.auties00.parley.sdp;

import com.github.auties00.parley.fuzz.FuzzInputs;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Random;
import java.util.function.Function;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Fuzzes the string components of every `SdpAttribute` record with text holding line breaks: the records validate
/// on construction, so one that constructs must write its line, and a component with a CR or LF is rejected by the
/// constructor rather than later by `toLine()`.
@DisplayName("SDP attribute line breaks")
class SdpAttributeLineBreakFuzzTest {
    private static final String ALPHABET = "ab \t:;=/\r\n";

    static Stream<Arguments> records() {
        return Stream.of(
                Arguments.of("rtpmap", (Function<String, SdpAttribute>) text ->
                        new SdpAttribute.Rtpmap(96, text, 90000, OptionalInt.empty())),
                Arguments.of("fmtp", (Function<String, SdpAttribute>) text -> new SdpAttribute.Fmtp(96, text)),
                Arguments.of("rtcp-fb type", (Function<String, SdpAttribute>) text ->
                        new SdpAttribute.RtcpFb(OptionalInt.of(96), text, Optional.empty())),
                Arguments.of("rtcp-fb parameter", (Function<String, SdpAttribute>) text ->
                        new SdpAttribute.RtcpFb(OptionalInt.of(96), "nack", Optional.of(text))),
                Arguments.of("extmap", (Function<String, SdpAttribute>) text -> new SdpAttribute.Extmap(1,
                        Optional.empty(), URI.create("urn:ietf:params:rtp-hdrext:sdes:mid"), Optional.of(text))),
                Arguments.of("ssrc attribute", (Function<String, SdpAttribute>) text ->
                        new SdpAttribute.Ssrc(1, text, Optional.empty())),
                Arguments.of("ssrc value", (Function<String, SdpAttribute>) text ->
                        new SdpAttribute.Ssrc(1, "cname", Optional.of(text))),
                Arguments.of("ssrc-group", (Function<String, SdpAttribute>) text ->
                        new SdpAttribute.SsrcGroup(text, List.of(1L, 2L))),
                Arguments.of("msid stream", (Function<String, SdpAttribute>) text ->
                        new SdpAttribute.Msid(text, Optional.empty())),
                Arguments.of("msid track", (Function<String, SdpAttribute>) text ->
                        new SdpAttribute.Msid("stream", Optional.of(text))),
                Arguments.of("mid", (Function<String, SdpAttribute>) SdpAttribute.Mid::new),
                Arguments.of("group semantics", (Function<String, SdpAttribute>) text ->
                        new SdpAttribute.Group(text, List.of("0"))),
                Arguments.of("group mid", (Function<String, SdpAttribute>) text ->
                        new SdpAttribute.Group("BUNDLE", List.of(text))),
                Arguments.of("rid id", (Function<String, SdpAttribute>) text ->
                        new SdpAttribute.Rid(text, SdpAttribute.Rid.Direction.SEND, List.of(), Map.of())),
                Arguments.of("rid restriction", (Function<String, SdpAttribute>) text ->
                        new SdpAttribute.Rid("h", SdpAttribute.Rid.Direction.SEND, List.of(),
                                Map.of("max-width", text))),
                Arguments.of("simulcast", (Function<String, SdpAttribute>) text -> new SdpAttribute.Simulcast(
                        List.of(List.of(new SdpAttribute.Simulcast.Stream(text, false))), List.of())),
                Arguments.of("ice-ufrag", (Function<String, SdpAttribute>) SdpAttribute.IceUfrag::new),
                Arguments.of("ice-pwd", (Function<String, SdpAttribute>) SdpAttribute.IcePwd::new),
                Arguments.of("ice-options", (Function<String, SdpAttribute>) text ->
                        new SdpAttribute.IceOptions(List.of(text))),
                Arguments.of("candidate", (Function<String, SdpAttribute>) SdpAttribute.Candidate::new),
                Arguments.of("fingerprint hash", (Function<String, SdpAttribute>) text ->
                        new SdpAttribute.Fingerprint(text, "AB:CD")),
                Arguments.of("fingerprint value", (Function<String, SdpAttribute>) text ->
                        new SdpAttribute.Fingerprint("sha-256", text)),
                Arguments.of("tls-id", (Function<String, SdpAttribute>) SdpAttribute.TlsId::new),
                Arguments.of("rtcp", (Function<String, SdpAttribute>) text ->
                        new SdpAttribute.Rtcp(9, Optional.of(text))),
                Arguments.of("remote-candidates", (Function<String, SdpAttribute>) text ->
                        new SdpAttribute.RemoteCandidates(
                                List.of(new SdpAttribute.RemoteCandidates.RemoteCandidate(1, text, 9)))),
                Arguments.of("other name", (Function<String, SdpAttribute>) text ->
                        new SdpAttribute.Other(text, Optional.empty())),
                Arguments.of("other value", (Function<String, SdpAttribute>) text ->
                        new SdpAttribute.Other("x", Optional.of(text))),
                Arguments.of("invalid name", (Function<String, SdpAttribute>) text ->
                        new SdpAttribute.Invalid(text, "v", "reason")),
                Arguments.of("invalid value", (Function<String, SdpAttribute>) text ->
                        new SdpAttribute.Invalid("x", text, "reason")));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("records")
    @DisplayName("rejects a line break on construction, so every record that constructs writes its line")
    void lineBreaks(String component, Function<String, SdpAttribute> factory) {
        var random = FuzzInputs.random(20261128L ^ component.hashCode());
        var rejectedBreaks = 0;
        for (var iteration = 0; iteration < FuzzInputs.iterations(5_000); iteration++) {
            var text = randomText(random);
            SdpAttribute attribute;
            try {
                attribute = factory.apply(text);
            } catch (IllegalArgumentException rejected) {
                if (text.indexOf('\r') >= 0 || text.indexOf('\n') >= 0) {
                    rejectedBreaks++;
                }
                continue;
            }
            assertDoesNotThrow(attribute::toLine, () -> component + " constructed from " + text
                    .replace("\r", "\\r").replace("\n", "\\n") + " but cannot write its line");
        }
        assertTrue(rejectedBreaks > 0, "some inputs held a line break");
        // a line break in the middle of an otherwise valid value
        assertThrows(IllegalArgumentException.class, () -> factory.apply("a\nb"));
        assertThrows(IllegalArgumentException.class, () -> factory.apply("a\r\nb"));
    }

    /// {@return one to six characters drawn from the alphabet, with a line break in about half}
    private static String randomText(Random random) {
        var builder = new StringBuilder();
        for (var length = 1 + random.nextInt(6); length > 0; length--) {
            builder.append(ALPHABET.charAt(random.nextInt(ALPHABET.length())));
        }
        if (random.nextBoolean()) {
            builder.insert(random.nextInt(builder.length() + 1), random.nextBoolean() ? '\n' : '\r');
        }
        return builder.toString();
    }
}
