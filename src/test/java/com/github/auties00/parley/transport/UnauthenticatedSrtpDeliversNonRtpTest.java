package com.github.auties00.parley.transport;

import com.github.auties00.parley.dtls.MemoryLink;
import com.github.auties00.parley.sdp.SdesCrypto;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Base64;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/// A STUN Binding request (first byte 0, RFC 7983) reaching an SDES transport on a path with no ICE agent or DTLS
/// layer in front, as an RFC 6263 keepalive on the media port does, is not RTP (RFC 3550 section A.1 requires version
/// 2): it is dropped as malformed, never unprotected as media under `UNAUTHENTICATED_SRTP` nor counted as a forgery
/// under an authenticated suite.
@DisplayName("SRTP and non-RTP datagrams")
class UnauthenticatedSrtpDeliversNonRtpTest {
    private static SdesCrypto line(SrtpCryptoSuite suite, byte[] key, byte[] salt, boolean unauthenticated) {
        var material = new byte[key.length + salt.length];
        System.arraycopy(key, 0, material, 0, key.length);
        System.arraycopy(salt, 0, material, key.length, salt.length);
        return SdesCrypto.parse("1 " + suite.name() + " inline:" + Base64.getEncoder().encodeToString(material)
                + (unauthenticated ? " UNAUTHENTICATED_SRTP" : ""));
    }

    @ParameterizedTest(name = "unauthenticated RTP: {0}")
    @ValueSource(booleans = {true, false})
    @DisplayName("drops a STUN Binding request as malformed instead of unprotecting it")
    void stunIsNotRtp(boolean unauthenticated) throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var keys = SrtpTransportTest.Keys.of(suite, 6263);
        var link = new MemoryLink();
        var transport = SrtpTransport.sdes(link.right, line(suite, keys.key2(), keys.salt2(), unauthenticated),
                line(suite, keys.key1(), keys.salt1(), unauthenticated));
        try {
            var received = new LinkedBlockingQueue<byte[]>();
            transport.setRtpReceiver((packet, _) -> received.add(SrtpTransportTest.bytes(packet)));
            // a 20-byte STUN Binding request: type 0x0001, length 0, the magic cookie, a transaction id
            var stun = new byte[]{0, 1, 0, 0, 0x21, 0x12, (byte) 0xA4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
            link.left.inject(stun);
            // a genuine packet afterwards proves the first one was processed
            var plain = SrtpTransportTest.rtp(7, 1, 20);
            var captured = new MemoryLink();
            try (var wire = SrtpTransport.sdes(captured.left, line(suite, keys.key1(), keys.salt1(), unauthenticated),
                    line(suite, keys.key2(), keys.salt2(), unauthenticated))) {
                wire.sendRtp(SrtpTransportTest.withTailroom(plain, wire.protectionOverhead()));
                link.left.inject(captured.left.sent.getLast());
            } finally {
                captured.close();
            }
            var first = received.poll(5, TimeUnit.SECONDS);
            assertEquals(12 + 20, first == null ? -1 : first.length,
                    "the first datagram delivered as RTP is the genuine packet");
            assertNull(received.poll(200, TimeUnit.MILLISECONDS));
            var statistics = transport.statistics();
            assertEquals(1, statistics.rtpPacketsReceived());
            assertEquals(1, statistics.malformedPackets());
            assertEquals(0, statistics.authenticationFailures());
        } finally {
            transport.close();
            link.close();
        }
    }
}
