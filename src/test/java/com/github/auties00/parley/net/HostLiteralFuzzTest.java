package com.github.auties00.parley.net;

import com.github.auties00.parley.fuzz.FuzzInputs;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/// Feeds mutated IP literals and host names to the literal check that lets
/// [NetworkStack#resolve(String,java.time.Duration)] answer an IP literal without a lookup.
@DisplayName("IP literal check of bounded resolution")
class HostLiteralFuzzTest {
    @Test
    @DisplayName("never throws and agrees with InetAddress.ofLiteral on mutated names")
    void agreesWithOfLiteral() {
        var random = FuzzInputs.random(0x5EED_3801L);
        var seeds = List.of("127.0.0.1", "::1", "[fe80::1]", "1.2.3.4", "::ffff:10.0.0.1", "2001:db8::1", "1",
                "stun.example.test", "1e2", "[::1");
        var alphabet = "0123456789abcdefx.:[]%-_ ";
        for (var i = 0; i < FuzzInputs.iterations(20_000); i++) {
            var name = new StringBuilder(seeds.get(random.nextInt(seeds.size())));
            for (var edits = random.nextInt(4); edits > 0; edits--) {
                var c = alphabet.charAt(random.nextInt(alphabet.length()));
                var at = name.isEmpty() ? 0 : random.nextInt(name.length() + 1);
                switch (random.nextInt(3)) {
                    case 0 -> name.insert(at, c);
                    case 1 -> {
                        if (at < name.length()) {
                            name.deleteCharAt(at);
                        }
                    }
                    default -> {
                        if (at < name.length()) {
                            name.setCharAt(at, c);
                        }
                    }
                }
            }
            var text = name.toString();
            InetAddress reference;
            try {
                reference = InetAddress.ofLiteral(text);
            } catch (IllegalArgumentException notLiteral) {
                reference = null;
            } catch (RuntimeException unexpected) {
                fail("ofLiteral threw " + unexpected + " for " + text);
                return;
            }
            var literal = BoundedResolution.literal(text);
            if (reference == null) {
                assertTrue(literal.isEmpty(), text);
            } else {
                assertEquals(reference, literal.orElseThrow(), text);
            }
        }
    }
}
