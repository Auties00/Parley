package com.github.auties00.parley.harness.sdp.abnf;

import com.github.auties00.parley.harness.sdp.SdpGrammar;
import com.github.auties00.parley.harness.sdp.RfcExamples;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The ABNF engine's test of itself: RFC 5234 and RFC 7405 semantics on small grammars, every example the RFCs give
/// accepted by their own grammar, and rejections that follow from the RFC rules as written.
@DisplayName("the ABNF engine")
class AbnfEngineTest {
    private static Abnf grammar(String text) {
        var texts = new LinkedHashMap<String, String>();
        texts.put("rfc5234", "ALPHA = %x41-5A / %x61-7A\nDIGIT = %x30-39\nSP = %x20\n");
        texts.put("test", ";@uses rfc5234\n" + text);
        var abnf = Abnf.of(texts);
        assertEquals(List.of(), abnf.problems());
        return abnf;
    }

    @Nested
    @DisplayName("RFC 5234 semantics")
    class Semantics {
        @Test
        @DisplayName("matches a quoted string in any case and %s strings only in theirs (RFC 7405)")
        void strings() {
            var abnf = grammar("a = \"abc\"\nb = %s\"abc\"\nc = %i\"abc\"\n");
            assertTrue(abnf.matches("test", "a", "AbC"));
            assertTrue(abnf.matches("test", "b", "abc"));
            assertFalse(abnf.matches("test", "b", "aBc"));
            assertTrue(abnf.matches("test", "c", "ABC"));
        }

        @Test
        @DisplayName("bounds repetitions as n*m, n and *, and options as zero or one")
        void repetitions() {
            var abnf = grammar("r = 2*3DIGIT\ne = 2DIGIT\no = [\"x\"] DIGIT\nany = *DIGIT\n");
            assertFalse(abnf.matches("test", "r", "1"));
            assertTrue(abnf.matches("test", "r", "12"));
            assertTrue(abnf.matches("test", "r", "123"));
            assertFalse(abnf.matches("test", "r", "1234"));
            assertTrue(abnf.matches("test", "e", "12"));
            assertFalse(abnf.matches("test", "e", "123"));
            assertTrue(abnf.matches("test", "o", "x1"));
            assertTrue(abnf.matches("test", "o", "1"));
            assertTrue(abnf.matches("test", "any", ""));
        }

        @Test
        @DisplayName("takes any option of an alternation, not only the first that matches a prefix")
        void ambiguity() {
            // a parsing-expression reading takes "a" and fails on the rest; ABNF allows "ab"
            var abnf = grammar("r = (\"a\" / \"ab\") \"c\"\n");
            assertTrue(abnf.matches("test", "r", "abc"));
            assertTrue(abnf.matches("test", "r", "ac"));
        }

        @Test
        @DisplayName("matches numeric values: ranges and concatenations")
        void numeric() {
            var abnf = grammar("r = %x0D.0A\nh = %x41-46\nd = %d65\nb = %b1000001\n");
            assertTrue(abnf.matches("test", "r", "\r\n"));
            assertTrue(abnf.matches("test", "h", "F"));
            assertFalse(abnf.matches("test", "h", "f"));
            assertTrue(abnf.matches("test", "d", "A"));
            assertTrue(abnf.matches("test", "b", "A"));
        }

        @Test
        @DisplayName("adds incremental alternatives and resolves names case-insensitively")
        void incremental() {
            var abnf = grammar("r = \"a\"\nR =/ \"b\"\n");
            assertTrue(abnf.matches("test", "r", "a"));
            assertTrue(abnf.matches("test", "r", "b"));
        }

        @Test
        @DisplayName("binds a prose value that names a rule of a loaded RFC, and throws for one it cannot bind")
        void prose() {
            var abnf = grammar("x = <DIGIT definition from RFC 5234>\ny = <addr-spec definition from RFC 5322>\n");
            assertTrue(abnf.matches("test", "x", "7"));
            assertThrows(UnboundRuleException.class, () -> abnf.matches("test", "y", "a@b"));
        }

        @Test
        @DisplayName("refuses left recursion")
        void leftRecursion() {
            var abnf = grammar("r = r \"a\" / \"a\"\n");
            assertThrows(IllegalStateException.class, () -> abnf.matches("test", "r", "aa"));
        }

        @Test
        @DisplayName("derives an optional element where the input allows it")
        void derivation() {
            var abnf = grammar("r = \"x\" [SP o] *(SP e)\no = \"o\" SP DIGIT\ne = 1*ALPHA SP 1*(ALPHA / DIGIT)\n");
            var tree = abnf.parse("test", "r", "x o 1 tcp passive").orElseThrow();
            assertEquals("o 1", tree.textOf("o").orElseThrow());
            assertEquals(List.of("tcp passive"), tree.findAll("e").stream().map(AbnfNode::text).toList());
            // the same words in another order are an extension, not the optional element
            var other = abnf.parse("test", "r", "x tcp passive o 1").orElseThrow();
            assertTrue(other.find("o").isEmpty());
        }
    }

    @Test
    @DisplayName("reads and links every module with no problem")
    void loads() {
        assertEquals(List.of(), Abnf.load().problems());
    }

    @TestFactory
    @DisplayName("accepts every example of the RFCs by their own grammar")
    Stream<DynamicTest> examples() {
        var abnf = Abnf.load();
        return RfcExamples.load().stream().map(example -> DynamicTest.dynamicTest(example.id(), () ->
                assertTrue(abnf.matches(example.module(), example.rule(), example.input()),
                        () -> example.id() + " (" + example.source() + ") is not " + example.module() + ":"
                                + example.rule() + ": " + example.input())));
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource(delimiter = '|', textBlock = """
            foundation of 33 ice-chars (RFC 8839: 1*32ice-char)|a=candidate:123456789012345678901234567890123 1 udp 1 192.0.2.1 9 typ host
            ufrag of 3 ice-chars (RFC 8839: 4*256ice-char)|a=ice-ufrag:abc
            password of 21 ice-chars (RFC 8839: 22*256ice-char)|a=ice-pwd:123456789012345678901
            lowercase fingerprint (RFC 8122: UHEX is A-F uppercase)|a=fingerprint:sha-256 ab:CD
            rid with an underscore (erratum 7132: 1*255 alpha-numeric)|a=rid:a_b send
            TCP candidate with tcptype before raddr (RFC 6544)|a=candidate:1 1 TCP 1 192.0.2.1 9 typ srflx tcptype active raddr 192.0.2.2 rport 9
            TCP candidate without tcptype (RFC 6544)|a=candidate:1 1 TCP 1 192.0.2.1 9 typ host
            srflx candidate without raddr (RFC 8839 section 5.1 prose)|a=candidate:1 1 UDP 1 192.0.2.1 9 typ srflx
            host candidate with raddr (RFC 8839 section 5.1 prose)|a=candidate:1 1 UDP 1 192.0.2.1 9 typ host raddr 192.0.2.2 rport 9
            version that is not a number (RFC 8866 version-field)|v=x
            mid without a value (RFC 5888)|a=mid:
            setup role outside RFC 4145|a=setup:hold
            msid identifier of 65 characters (RFC 8830: 1*64token-char)|a=msid:12345678901234567890123456789012345678901234567890123456789012345
            sctp-port of 6 digits (RFC 8841: 1*5DIGIT)|a=sctp-port:123456
            flag attribute with a value|a=rtcp-mux:1
            """)
    @DisplayName("rejects what the RFC rules exclude")
    void rejects(String why, String line) {
        var findings = SdpGrammar.load().checkLine(line);
        assertFalse(findings.isEmpty(), () -> why + ": the grammar accepted " + line);
        assertTrue(findings.stream().allMatch(finding -> finding.kind() == SdpGrammar.Kind.REJECTED),
                () -> why + ": " + findings);
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource(delimiter = '|', textBlock = """
            rtcp with an address (erratum 1050)|a=rtcp:9 IN IP4 0.0.0.0
            nack without parameters (erratum 2853)|a=rtcp-fb:96 nack
            TCP candidate in RFC 6544 order|a=candidate:1 1 TCP 1 192.0.2.1 9 typ srflx raddr 192.0.2.2 rport 9 tcptype active
            mDNS host candidate|a=candidate:1 1 udp 2122260223 0a3b3c4d-1111-2222-3333-444455556666.local 50000 typ host generation 0
            IPv6 connection|c=IN IP6 2001:db8::1
            empty BUNDLE group (RFC 5888 *(SP identification-tag))|a=group:BUNDLE
            crypto with lifetime and MKI|a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz|2^20|1:4
            """)
    @DisplayName("accepts what the RFC rules allow")
    void accepts(String why, String line) {
        assertEquals(List.of(), SdpGrammar.load().checkLine(line), why);
    }

    @Test
    @DisplayName("rejects a description whose lines end with LF alone")
    void lineEnds() {
        var findings = SdpGrammar.load().checkDescription("v=0\no=- 1 1 IN IP4 192.0.2.1\ns=-\nt=0 0\n");
        assertTrue(findings.stream().anyMatch(finding -> finding.line() == 0), () -> findings.toString());
    }
}
