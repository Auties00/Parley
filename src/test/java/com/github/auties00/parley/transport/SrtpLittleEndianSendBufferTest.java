package com.github.auties00.parley.transport;

import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// The send checks that keep a keystream or an AES-GCM nonce from being used twice (RFC 3711 section 9.1, RFC 7714
/// section 14.1), the retired-SSRC check and the send index guard, read the SSRC and sequence number in network order
/// even from a little-endian buffer, as the srtp library does.
@DisplayName("SRTP sends from a little-endian buffer")
@Timeout(60)
class SrtpLittleEndianSendBufferTest {
    private static ByteBuffer littleEndian(byte[] packet) {
        return ByteBuffer.wrap(packet).order(ByteOrder.LITTLE_ENDIAN);
    }

    @ParameterizedTest
    @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"})
    @DisplayName("a retired SSRC sends nothing more, whatever the byte order of the buffer")
    void retiredSource(SrtpCryptoSuite suite) throws Exception {
        try (var pair = SrtpTransportTest.Pair.sdes(suite, SrtpOptions.DEFAULT)) {
            var ssrc = 0x11223344L;
            pair.left().sendRtp(ByteBuffer.wrap(SrtpTransportTest.rtp(ssrc, 7, 40)));
            assertNotNull(pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
            pair.left().retireSendSource(ssrc);
            // the same index again from a fresh context: the keystream of the first packet, reused
            assertThrows(IOException.class, () -> pair.left().sendRtp(littleEndian(SrtpTransportTest.rtp(ssrc, 7, 40))));
            assertNull(pair.rtpAtRight().poll(500, TimeUnit.MILLISECONDS), "the retired SSRC got through");
        }
    }

    @ParameterizedTest
    @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"})
    @DisplayName("a retired SSRC sends no more RTCP, whatever the byte order of the buffer")
    void retiredSourceRtcp(SrtpCryptoSuite suite) throws Exception {
        try (var pair = SrtpTransportTest.Pair.sdes(suite, SrtpOptions.DEFAULT)) {
            var ssrc = 0x55667788L;
            pair.left().sendRtcp(ByteBuffer.wrap(SrtpTransportTest.senderReport(ssrc)));
            assertNotNull(pair.rtcpAtRight().poll(5, TimeUnit.SECONDS));
            pair.left().retireSendSource(ssrc);
            // a fresh SRTCP context starts again at index 0: the keystream of the first report, reused
            assertThrows(IOException.class, () -> pair.left().sendRtcp(littleEndian(SrtpTransportTest.senderReport(ssrc))));
        }
    }

    @ParameterizedTest
    @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"})
    @DisplayName("other bytes under an index already used are refused, whatever the byte order of the buffer")
    void otherBytesUnderOneIndex(SrtpCryptoSuite suite) throws Exception {
        try (var pair = SrtpTransportTest.Pair.sdes(suite, SrtpOptions.DEFAULT)) {
            var ssrc = 0x0A0B0C0DL;
            var first = SrtpTransportTest.rtp(ssrc, 5, 40);
            pair.left().sendRtp(ByteBuffer.wrap(first));
            assertNotNull(pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
            var other = SrtpTransportTest.rtp(ssrc, 5, 40);
            other[other.length - 1] ^= 0x5A;
            assertThrows(IOException.class, () -> pair.left().sendRtp(littleEndian(other)),
                    "other bytes were protected under the index of a packet already sent");
        }
    }
}
