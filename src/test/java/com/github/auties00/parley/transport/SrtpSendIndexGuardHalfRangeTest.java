package com.github.auties00.parley.transport;

import com.github.auties00.parley.dtls.MemoryLink;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/// [SrtpSendIndexGuard] estimates a packet's index as RFC 3711 Appendix A does, like the srtp library and every
/// receiver: with the highest sequence number below `2^15`, a jump of exactly `2^15` is a new index ahead, not one
/// older than the send window.
@DisplayName("SRTP send index guard at a jump of half the sequence space")
@Timeout(60)
class SrtpSendIndexGuardHalfRangeTest {
    @ParameterizedTest
    @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"})
    @DisplayName("a sequence number 2^15 past the highest is sent under the next index RFC 3711 Appendix A names")
    void jumpOfHalfTheSpace(SrtpCryptoSuite suite) throws Exception {
        var keys = SrtpTransportTest.Keys.of(suite, 11);
        var link = new MemoryLink();
        var sender = SrtpTransport.sdes(link.left, keys.first(suite), keys.second(suite));
        var receiver = SrtpTransport.sdes(link.right, keys.second(suite), keys.first(suite));
        var received = new LinkedBlockingQueue<byte[]>();
        receiver.setRtpReceiver((packet, _) -> received.add(SrtpTransportTest.bytes(packet)));
        try {
            sender.sendRtp(ByteBuffer.wrap(SrtpTransportTest.rtp(0x1234, 100, 50)));
            assertNotNull(received.poll(5, TimeUnit.SECONDS));
            assertDoesNotThrow(() -> sender.sendRtp(ByteBuffer.wrap(SrtpTransportTest.rtp(0x1234, 100 + 32768, 50))),
                    "the packet 2^15 ahead was refused");
            assertNotNull(received.poll(5, TimeUnit.SECONDS), "the receiver accepts it");
        } finally {
            sender.close();
            receiver.close();
            link.close();
        }
    }
}
