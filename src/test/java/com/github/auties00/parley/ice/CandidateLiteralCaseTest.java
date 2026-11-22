package com.github.auties00.parley.ice;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// The `candidate-attribute` grammar of RFC 8839 section 5.1 spells `"typ"`, `"raddr"` and `"rport"` as ABNF string
/// literals, which RFC 5234 section 2.3 makes case-insensitive: `IceCandidate.parse` accepts them in any case.
@DisplayName("IceCandidate literal keywords")
class CandidateLiteralCaseTest {
    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {
            "candidate:1 1 UDP 1686052607 203.0.113.35 3480 TYP srflx raddr 192.0.2.10 rport 54400",
            "candidate:1 1 UDP 1686052607 203.0.113.35 3480 Typ srflx raddr 192.0.2.10 rport 54400",
            "candidate:1 1 UDP 1686052607 203.0.113.35 3480 typ srflx RADDR 192.0.2.10 RPORT 54400"
    })
    @DisplayName("parses the keywords whatever their case, as ABNF literals are case-insensitive")
    void caseInsensitiveKeywords(String attribute) {
        var candidate = IceCandidate.parse(attribute);
        assertEquals(IceCandidateType.SERVER_REFLEXIVE, candidate.type());
        assertEquals(Optional.of(new InetSocketAddress(InetAddress.ofLiteral("192.0.2.10"), 54400)),
                candidate.relatedAddress(), attribute);
    }
}
