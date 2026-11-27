package com.github.auties00.parley.sdp;

import com.github.auties00.parley.fuzz.FuzzInputs;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.URI;
import java.util.List;
import java.util.Optional;
import java.util.Random;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Fuzzes the `a=extmap` URI, the `a=group` tags and the `a=candidate` text with empty, relative, whitespace and
/// control-character text: a record that constructs reads back from its own line as an equal record, and a `BUNDLE`
/// group names only tags an `a=mid` can carry.
@DisplayName("SDP attribute read back")
class SdpAttributeReadBackFuzzTest {
    private static final String URI_ALPHABET = "urn:ab/#?.%-_0\u0001\u007F";

    private static final String TAG_ALPHABET = "ab0-_.~\u0001\u0000\u001F\u007F\u0085\u00E9\uD800";

    private static final String CANDIDATE_ALPHABET = "1a. \t\u0001\u0000\u0008\u000B\u001C\u001F\u007F\u0085\u00A0\u2000\u3000";

    @ParameterizedTest
    @ValueSource(strings = {"", "relative/path", "#frag", "?query", "mid"})
    @DisplayName("refuses an extension URI that is not absolute")
    void relativeUri(String uri) {
        assertThrows(IllegalArgumentException.class,
                () -> new SdpAttribute.Extmap(1, Optional.empty(), URI.create(uri), Optional.empty()));
        assertThrows(IllegalArgumentException.class,
                () -> com.github.auties00.parley.peer.RtpHeaderExtensionCapability.of(uri));
    }

    @ParameterizedTest
    @ValueSource(strings = {"a\u0001", "\u0001a", "a\u007F", "abcdefghijklmnopq", "a\uD800", "a\u0085"})
    @DisplayName("refuses a group tag no a=mid can carry")
    void groupTag(String tag) {
        assertThrows(IllegalArgumentException.class, () -> new SdpAttribute.Group("BUNDLE", List.of(tag)));
        assertThrows(IllegalArgumentException.class, () -> new SdpAttribute.Mid(tag));
    }

    @Test
    @DisplayName("reads every constructed extmap back as itself")
    void extmap() {
        var random = FuzzInputs.random(0xE47AL);
        var built = roundTrip(random, URI_ALPHABET, text -> {
            URI uri;
            try {
                uri = new URI(text);
            } catch (java.net.URISyntaxException exception) {
                throw new IllegalArgumentException(exception);
            }
            return new SdpAttribute.Extmap(1 + random.nextInt(14), Optional.empty(), uri, Optional.empty());
        });
        assertTrue(built > 50, "enough extmaps constructed: " + built);
    }

    @Test
    @DisplayName("reads every constructed group back as itself")
    void group() {
        var random = FuzzInputs.random(0x6E0FL);
        var built = roundTrip(random, TAG_ALPHABET, text -> new SdpAttribute.Group("BUNDLE", List.of("0", text)));
        assertTrue(built > 50, "enough groups constructed: " + built);
    }

    @ParameterizedTest
    @ValueSource(strings = {"1 1 udp 1 1.2.3.4 5 typ host\u0001", "\u0001 1 1 udp 1 1.2.3.4 5 typ host",
            "1 1 udp 1 1.2.3.4\u0000 5 typ host", "1 1 udp 1 1.2.3.4 5 typ host\u007F"})
    @DisplayName("refuses a candidate holding a control character, which the parser would trim away")
    void candidateControl(String value) {
        assertThrows(IllegalArgumentException.class, () -> new SdpAttribute.Candidate(value));
    }

    @Test
    @DisplayName("reads every constructed candidate back as itself")
    void candidate() {
        var random = FuzzInputs.random(0xCA4DL);
        var built = roundTrip(random, CANDIDATE_ALPHABET,
                text -> new SdpAttribute.Candidate("1 1 udp 1 1.2.3.4 5 typ host" + text));
        assertTrue(built > 50, "enough candidates constructed: " + built);
    }

    /// {@return how many records of random text built; each one must read back from its line as itself}
    private static int roundTrip(Random random, String alphabet, Function<String, SdpAttribute> factory) {
        var built = 0;
        for (var round = 0; round < FuzzInputs.iterations(20_000); round++) {
            var length = random.nextInt(0, 20);
            var builder = new StringBuilder();
            for (var i = 0; i < length; i++) {
                builder.append(alphabet.charAt(random.nextInt(alphabet.length())));
            }
            SdpAttribute attribute;
            try {
                attribute = factory.apply(builder.toString());
            } catch (IllegalArgumentException rejected) {
                continue;
            }
            built++;
            var line = attribute.toLine();
            assertEquals(attribute, SdpAttribute.parse(line),
                    () -> "reads back differently: " + line.toString().chars().mapToObj(Integer::toHexString).toList());
        }
        return built;
    }
}
