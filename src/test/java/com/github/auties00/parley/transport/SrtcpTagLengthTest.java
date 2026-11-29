package com.github.auties00.parley.transport;

import com.github.auties00.parley.dtls.MemoryLink;
import com.github.auties00.parley.sdp.SdesCrypto;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Random;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// Checks SRTCP of the HMAC-SHA1 suites against an independent implementation of RFC 3711 written on the JDK's AES
/// and HMAC, the reference a libsrtp peer agrees with: the 32-bit suites authenticate SRTCP with an 80-bit tag, so
/// their SRTCP is byte for byte the SRTCP of the matching 80-bit suite.
@DisplayName("SRTCP authentication tag")
class SrtcpTagLengthTest {
    @ParameterizedTest(name = "{0}")
    @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_32", "AES_CM_128_HMAC_SHA1_80",
            "AES_256_CM_HMAC_SHA1_32", "AES_256_CM_HMAC_SHA1_80"})
    @DisplayName("protects and unprotects SRTCP with an 80-bit tag, as the reference does")
    void reference(SrtpCryptoSuite suite) throws Exception {
        // seed: the key material is irrelevant
        var random = new Random(0x5A7C);
        var localKey = new byte[suite.masterKeyLength()];
        var localSalt = new byte[suite.masterSaltLength()];
        var remoteKey = new byte[suite.masterKeyLength()];
        var remoteSalt = new byte[suite.masterSaltLength()];
        random.nextBytes(localKey);
        random.nextBytes(localSalt);
        random.nextBytes(remoteKey);
        random.nextBytes(remoteSalt);
        try (var link = new MemoryLink()) {
            var transport = SrtpTransport.sdes(link.left, crypto(suite, localKey, localSalt),
                    crypto(suite, remoteKey, remoteSalt));
            var received = new LinkedBlockingQueue<byte[]>();
            transport.setRtcpReceiver((packet, _) -> {
                var bytes = new byte[packet.remaining()];
                packet.get(bytes);
                received.add(bytes);
            });
            try {
                var report = senderReport(0x1234_5678);
                transport.sendRtcp(ByteBuffer.wrap(report));
                var wire = link.left.sent.getLast();
                assertEquals(report.length + 4 + 10, wire.length, "E flag and index, then an 80-bit tag");
                var index = ByteBuffer.wrap(wire, report.length, 4).getInt() & 0x7FFFFFFF;
                assertArrayEquals(protect(localKey, localSalt, report, index), wire);

                var inbound = senderReport(0x0BAD_CAFE);
                link.right.inject(protect(remoteKey, remoteSalt, inbound, 5));
                assertArrayEquals(inbound, received.poll(5, TimeUnit.SECONDS));
                assertEquals(0, transport.statistics().authenticationFailures());
            } finally {
                transport.close();
            }
        }
    }

    private static SdesCrypto crypto(SrtpCryptoSuite suite, byte[] key, byte[] salt) {
        var material = new byte[key.length + salt.length];
        System.arraycopy(key, 0, material, 0, key.length);
        System.arraycopy(salt, 0, material, key.length, salt.length);
        return new SdesCrypto(1, suite, material);
    }

    private static byte[] senderReport(int ssrc) {
        return ByteBuffer.allocate(28).put((byte) 0x80).put((byte) 200).putShort((short) 6).putInt(ssrc)
                .putLong(0x1122334455667788L).putInt(1234).putInt(5).putInt(500).array();
    }

    /// {@return `rtcp` protected as SRTCP under `index` per RFC 3711 sections 3.4, 4.1.1 and 4.3, with an 80-bit
    /// HMAC-SHA1 tag}
    private static byte[] protect(byte[] masterKey, byte[] masterSalt, byte[] rtcp, int index) throws Exception {
        var encryptionKey = derive(masterKey, masterSalt, 3, masterKey.length);
        var authenticationKey = derive(masterKey, masterSalt, 4, 20);
        var salt = derive(masterKey, masterSalt, 5, 14);
        var iv = Arrays.copyOf(salt, 16);
        for (var i = 0; i < 4; i++) {
            iv[4 + i] ^= rtcp[4 + i];
            iv[10 + i] ^= (byte) (index >>> (24 - 8 * i));
        }
        var cipher = Cipher.getInstance("AES/CTR/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(encryptionKey, "AES"), new IvParameterSpec(iv));
        var out = ByteBuffer.allocate(rtcp.length + 4 + 10);
        out.put(rtcp, 0, 8).put(cipher.doFinal(rtcp, 8, rtcp.length - 8)).putInt(0x80000000 | index);
        var mac = Mac.getInstance("HmacSHA1");
        mac.init(new SecretKeySpec(authenticationKey, "HmacSHA1"));
        mac.update(out.array(), 0, rtcp.length + 4);
        return out.put(mac.doFinal(), 0, 10).array();
    }

    /// {@return the `length`-byte session key of `label` derived with the AES-CM PRF and a key derivation rate of
    /// zero (RFC 3711 section 4.3)}
    private static byte[] derive(byte[] masterKey, byte[] masterSalt, int label, int length) throws Exception {
        var iv = Arrays.copyOf(masterSalt, 16);
        iv[7] ^= (byte) label;
        var cipher = Cipher.getInstance("AES/CTR/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(masterKey, "AES"), new IvParameterSpec(iv));
        return cipher.doFinal(new byte[length]);
    }
}
