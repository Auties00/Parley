package com.github.auties00.parley.transport;

import com.github.auties00.parley.dtls.MemoryLink;
import com.github.auties00.parley.sdp.SdesCrypto;
import com.github.auties00.srtp.SrtpContextFactory;
import com.github.auties00.srtp.SrtpCryptoSuite;
import com.github.auties00.srtp.SrtpErrorStatus;
import com.github.auties00.srtp.SrtpPacket;
import com.github.auties00.srtp.SrtpTransformer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Base64;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// Covers the RFC 4568 session parameters an SDES-keyed [SrtpTransport] applies: the key derivation rate against an
/// independent sender of the srtp library, the unencrypted and unauthenticated forms on the wire, and the lines it
/// must refuse instead of keying.
@DisplayName("SDES session parameters")
class SdesSessionParametersTest {
    private static final SrtpCryptoSuite SUITE = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;

    private static final SrtpTransportTest.Keys KEYS = SrtpTransportTest.Keys.of(SUITE, 4568);

    /// {@return the line of the first key with `parameters`}
    private static SdesCrypto first(String... parameters) {
        return line(KEYS.key1(), KEYS.salt1(), parameters);
    }

    /// {@return the line of the second key with `parameters`}
    private static SdesCrypto second(String... parameters) {
        return line(KEYS.key2(), KEYS.salt2(), parameters);
    }

    private static SdesCrypto line(byte[] key, byte[] salt, String... parameters) {
        var material = new byte[key.length + salt.length];
        System.arraycopy(key, 0, material, 0, key.length);
        System.arraycopy(salt, 0, material, key.length, salt.length);
        return SdesCrypto.parse("1 " + SUITE.name() + " inline:" + Base64.getEncoder().encodeToString(material)
                + (parameters.length == 0 ? "" : " " + String.join(" ", parameters)));
    }

    @ParameterizedTest(name = "KDR={0}")
    @ValueSource(ints = {1, 4})
    @DisplayName("receives every packet of a sender that re-derives its session keys at the line's KDR")
    void keyDerivationRate(int exponent) throws Exception {
        var link = new MemoryLink();
        var received = new LinkedBlockingQueue<byte[]>();
        try (var transport = SrtpTransport.sdes(link.right, second(), first("KDR=" + exponent));
             var sender = new SrtpTransformer(new SrtpContextFactory(KEYS.key1(), KEYS.salt1(), SUITE.policy(),
                     SrtpTransport.rtcpPolicy(SUITE), 1L << exponent))) {
            transport.setRtpReceiver((packet, _) -> received.add(SrtpTransportTest.bytes(packet)));
            var packets = 4 << exponent;
            for (var sequence = 0; sequence < packets; sequence++) {
                var plain = SrtpTransportTest.rtp(0x4568, sequence, 40);
                var buffer = Arrays.copyOf(plain, plain.length + 16);
                var packet = new SrtpPacket(buffer, 0, plain.length);
                assertEquals(SrtpErrorStatus.OK, sender.protectRtp(packet));
                link.left.inject(packet.toByteArray());
                assertArrayEquals(plain, received.poll(5, TimeUnit.SECONDS), "packet " + sequence);
            }
            assertEquals(0, transport.statistics().authenticationFailures());
        } finally {
            link.close();
        }
    }

    @Test
    @DisplayName("sends RTP payloads in the clear under UNENCRYPTED_SRTP, still authenticated")
    void unencryptedSrtp() throws Exception {
        try (var pair = pair("UNENCRYPTED_SRTP")) {
            var plain = SrtpTransportTest.rtp(7, 1, 100);
            pair.left().sendRtp(SrtpTransportTest.withTailroom(plain, pair.left().protectionOverhead()));
            var wire = pair.link().left.sent.getLast();
            assertEquals(plain.length + 10, wire.length);
            assertArrayEquals(plain, Arrays.copyOf(wire, plain.length));
            assertArrayEquals(plain, pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
        }
    }

    @Test
    @DisplayName("sends RTCP in the clear with the encryption flag clear under UNENCRYPTED_SRTCP")
    void unencryptedSrtcp() throws Exception {
        try (var pair = pair("UNENCRYPTED_SRTCP")) {
            var report = SrtpTransportTest.senderReport(9);
            pair.left().sendRtcp(SrtpTransportTest.withTailroom(report, pair.left().protectionOverhead()));
            var wire = pair.link().left.sent.getLast();
            assertArrayEquals(report, Arrays.copyOf(wire, report.length));
            assertEquals(0, wire[report.length] & 0x80, "the E flag is set");
            assertArrayEquals(report, pair.rtcpAtRight().poll(5, TimeUnit.SECONDS));
            var plain = SrtpTransportTest.rtp(9, 1, 100);
            pair.left().sendRtp(SrtpTransportTest.withTailroom(plain, pair.left().protectionOverhead()));
            assertFalse(Arrays.equals(plain, Arrays.copyOf(pair.link().left.sent.getLast(), plain.length)),
                    "RTP must stay encrypted");
            assertArrayEquals(plain, pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
        }
    }

    @Test
    @DisplayName("sends RTP without a tag under UNAUTHENTICATED_SRTP")
    void unauthenticatedSrtp() throws Exception {
        try (var pair = pair("UNAUTHENTICATED_SRTP")) {
            var plain = SrtpTransportTest.rtp(11, 1, 100);
            pair.left().sendRtp(SrtpTransportTest.withTailroom(plain, pair.left().protectionOverhead()));
            assertEquals(plain.length, pair.link().left.sent.getLast().length);
            assertArrayEquals(plain, pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
        }
    }

    @Test
    @DisplayName("refuses lines it cannot honour or that disagree on a session-wide parameter")
    void refused() {
        var link = new MemoryLink();
        try {
            assertThrows(IllegalArgumentException.class,
                    () -> SrtpTransport.sdes(link.left, first("UNENCRYPTED_SRTP"), second()));
            assertThrows(IllegalArgumentException.class,
                    () -> SrtpTransport.sdes(link.left, first(), second("UNAUTHENTICATED_SRTP")));
            assertThrows(IllegalArgumentException.class,
                    () -> SrtpTransport.sdes(link.left, first("FEC_ORDER=SRTP_FEC"), second()));
            assertThrows(IllegalArgumentException.class, () -> SrtpTransport.sdes(link.left,
                    first("FEC_KEY=inline:" + Base64.getEncoder().encodeToString(new byte[30])), second()));
            assertThrows(IllegalArgumentException.class, () -> SrtpTransport.sdes(link.left,
                    first("UNENCRYPTED_SRTP"), second("UNENCRYPTED_SRTP"),
                    SrtpOptions.DEFAULT.withCryptex(true)));
            var gcm = SdesCrypto.generate(1, SrtpCryptoSuite.AEAD_AES_128_GCM);
            var unencryptedGcm = SdesCrypto.parse(gcm.value() + " UNENCRYPTED_SRTCP");
            assertThrows(IllegalArgumentException.class,
                    () -> SrtpTransport.sdes(link.left, unencryptedGcm, unencryptedGcm));
        } finally {
            link.close();
        }
    }

    @Test
    @DisplayName("keys with a line carrying optional and advisory parameters")
    void optionalParameters() throws Exception {
        var link = new MemoryLink();
        var left = SrtpTransport.sdes(link.left, first("WSH=128", "-X-VENDOR=1", "FEC_ORDER=FEC_SRTP"),
                second("WSH=64"));
        var right = SrtpTransport.sdes(link.right, second("WSH=64"),
                first("WSH=128", "-X-VENDOR=1", "FEC_ORDER=FEC_SRTP"));
        try (var pair = SrtpTransportTest.Pair.wire(left, right, link)) {
            var plain = SrtpTransportTest.rtp(13, 1, 50);
            pair.left().sendRtp(ByteBuffer.wrap(plain));
            assertArrayEquals(plain, pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
        }
    }

    /// {@return two transports keyed with lines that both carry `parameter`}
    private static SrtpTransportTest.Pair pair(String parameter) {
        var link = new MemoryLink();
        var left = SrtpTransport.sdes(link.left, first(parameter), second(parameter));
        var right = SrtpTransport.sdes(link.right, second(parameter), first(parameter));
        return SrtpTransportTest.Pair.wire(left, right, link);
    }
}
