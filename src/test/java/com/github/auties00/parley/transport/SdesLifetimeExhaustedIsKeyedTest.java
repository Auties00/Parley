package com.github.auties00.parley.transport;

import com.github.auties00.parley.dtls.MemoryLink;
import com.github.auties00.parley.sdp.SdesCrypto;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// [SrtpTransport#isKeyed()] answers whether the transport is keyed and can send, so once this side's SDES key has
/// protected as many RTP and RTCP packets as its lifetime allows, and every send throws until new keys are
/// negotiated, it answers `false`.
@DisplayName("SrtpTransport.isKeyed after the SDES key lifetime is used up")
class SdesLifetimeExhaustedIsKeyedTest {
    @Test
    @DisplayName("a transport whose key may protect no more RTP or RTCP packet does not report that it can send")
    void exhaustedIsNotKeyed() throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var keys = SrtpTransportTest.Keys.of(suite, 31);
        // a key of lifetime 2 protects one RTP and one RTCP packet (RFC 4568 section 6.1)
        var limited = SdesCrypto.parse(keys.first(suite).value() + "|2");
        var link = new MemoryLink();
        var left = SrtpTransport.sdes(link.left, limited, keys.second(suite));
        var right = SrtpTransport.sdes(link.right, keys.second(suite), limited);
        try (var pair = SrtpTransportTest.Pair.wire(left, right, link)) {
            left.sendRtp(SrtpTransportTest.withTailroom(SrtpTransportTest.rtp(1, 0, 20), 32));
            left.sendRtcp(SrtpTransportTest.withTailroom(SrtpTransportTest.senderReport(1), 32));
            assertThrows(IOException.class,
                    () -> left.sendRtp(SrtpTransportTest.withTailroom(SrtpTransportTest.rtp(1, 1, 20), 32)));
            assertThrows(IOException.class,
                    () -> left.sendRtcp(SrtpTransportTest.withTailroom(SrtpTransportTest.senderReport(1), 32)));
            assertFalse(left.isKeyed(), "isKeyed() says the transport can send, but its key may protect no RTP and "
                    + "no RTCP packet more");
        }
    }
}
