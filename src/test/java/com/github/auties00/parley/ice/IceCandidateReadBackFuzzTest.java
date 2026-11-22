package com.github.auties00.parley.ice;

import com.github.auties00.parley.fuzz.FuzzInputs;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.InetSocketAddress;
import java.util.Optional;
import java.util.Random;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Fuzzes the username fragment and the unresolved related host of a constructed candidate with empty, spaced,
/// control and non-ASCII text: every candidate that constructs reads back from its own [IceCandidate#toSdp()] as
/// itself.
@DisplayName("ICE candidate read back")
class IceCandidateReadBackFuzzTest {
    private static final String ALPHABET = "aZ09+/ -.:_\t\u0001\u007Fé\uD800";

    @ParameterizedTest
    @ValueSource(strings = {"", "a b", "ab\u0001", "é", "a-b", "a\tb", "a\u007F"})
    @DisplayName("refuses a username fragment outside ice-char")
    void usernameFragment(String ufrag) {
        assertThrows(IllegalArgumentException.class, () -> host(Optional.of(ufrag)));
        assertThrows(IllegalArgumentException.class, () -> host(Optional.empty()).withUsernameFragment(ufrag));
        assertThrows(IllegalArgumentException.class,
                () -> IceCandidate.parse("candidate:1 1 udp 1 192.0.2.1 9 typ host ufrag " + ufrag));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "a b", "x\u0001", "é.local", "a\u007F"})
    @DisplayName("refuses an unresolved related host that is not a visible ASCII token")
    void relatedHost(String host) {
        assertThrows(IllegalArgumentException.class,
                () -> reflexive(Optional.of(InetSocketAddress.createUnresolved(host, 3))));
    }

    @Test
    @DisplayName("keeps a related IP literal and an mDNS related host")
    void validRelated() {
        assertDoesNotThrow(() -> reflexive(Optional.of(new InetSocketAddress("192.0.2.10", 3))));
        var mdns = reflexive(Optional.of(InetSocketAddress.createUnresolved("6b7e9d1c.local", 3)));
        assertEquals(mdns, IceCandidate.parse(mdns.toSdp()));
    }

    @Test
    @DisplayName("reads every candidate with a constructed username fragment back as itself")
    void usernameFragmentRoundTrip() {
        var built = roundTrip(FuzzInputs.random(0x0F2AL), text -> host(Optional.of(text)));
        assertTrue(built > 50, "enough candidates constructed: " + built);
    }

    @Test
    @DisplayName("reads every candidate with a constructed related host back as itself")
    void relatedHostRoundTrip() {
        var built = roundTrip(FuzzInputs.random(0x4ADDL),
                text -> reflexive(Optional.of(InetSocketAddress.createUnresolved("h" + text, 7))));
        assertTrue(built > 50, "enough candidates constructed: " + built);
    }

    /// {@return a UDP host candidate with the given username fragment}
    private static IceCandidate host(Optional<String> ufrag) {
        return new IceCandidate("1", 1, IceProtocol.UDP, 2122260223L, "192.0.2.10", 54400, IceCandidateType.HOST,
                Optional.empty(), Optional.empty(), ufrag, Optional.empty());
    }

    /// {@return a UDP server-reflexive candidate with the given related address}
    private static IceCandidate reflexive(Optional<InetSocketAddress> related) {
        return new IceCandidate("2", 1, IceProtocol.UDP, 1686052607L, "203.0.113.35", 3480, IceCandidateType.SERVER_REFLEXIVE,
                Optional.empty(), related, Optional.of("EsAw"), Optional.empty());
    }

    /// {@return how many candidates of random text built; each one must read back from its string as itself}
    private static int roundTrip(Random random, Function<String, IceCandidate> factory) {
        var built = 0;
        for (var round = 0; round < FuzzInputs.iterations(20_000); round++) {
            var length = random.nextInt(0, 12);
            var builder = new StringBuilder();
            for (var i = 0; i < length; i++) {
                builder.append(ALPHABET.charAt(random.nextInt(ALPHABET.length())));
            }
            IceCandidate candidate;
            try {
                candidate = factory.apply(builder.toString());
            } catch (IllegalArgumentException rejected) {
                continue;
            }
            built++;
            var line = candidate.toSdp();
            IceCandidate parsed;
            try {
                parsed = IceCandidate.parse(line);
            } catch (IllegalArgumentException refused) {
                throw new AssertionError("does not read back: "
                        + line.chars().mapToObj(Integer::toHexString).toList(), refused);
            }
            assertEquals(line, parsed.toSdp(), "reads back differently");
            assertEquals(candidate.usernameFragment(), parsed.usernameFragment());
        }
        return built;
    }
}
