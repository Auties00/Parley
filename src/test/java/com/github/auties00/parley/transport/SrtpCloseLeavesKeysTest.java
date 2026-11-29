package com.github.auties00.parley.transport;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.sdp.SdesCrypto;
import com.github.auties00.srtp.SrtpCryptoSuite;
import com.sun.management.HotSpotDiagnosticMXBean;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.lang.ref.Reference;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// [RtpTransport#close()] "stops the transport and wipes its keys". After an SDES [SrtpTransport] has protected and
/// unprotected a packet in each direction and was closed, a heap dump of the live objects must not hold its keys: not
/// the master keys of the two `a=crypto` lines (which every crypto context copies under a `KDR` session parameter),
/// and not the session encryption keys derived from them (which every context's cipher keeps).
///
/// The test keeps the keys only as hexadecimal strings, never as byte arrays, so the only byte arrays in the dump that
/// hold them are the transport's own.
class SrtpCloseLeavesKeysTest {
    private static final SrtpCryptoSuite SUITE = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;

    /// A path that keeps what is sent, for the test to hand to the other transport.
    private static final class Wire implements DatagramTransport {
        final List<ByteBuffer> sent = new ArrayList<>();
        PacketReceiver receiver;

        @Override
        public void send(ByteBuffer datagram) {
            var copy = ByteBuffer.allocate(datagram.remaining());
            copy.put(datagram.duplicate()).flip();
            sent.add(copy);
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
            this.receiver = receiver;
        }

        @Override
        public int maxDatagramSize() {
            return 1200;
        }

        @Override
        public void close() {
        }
    }

    @Test
    @DisplayName("closing a transport keyed with a KDR leaves no master key in memory")
    void masterKeysUnderKdr() throws Exception {
        var keys = new String[4];
        var transports = open(keys, List.of("KDR=1"));
        for (var transport : transports) {
            transport.close();
        }
        var found = findInLiveHeap(keys[0], keys[2]);
        Reference.reachabilityFence(transports);
        assertEquals(List.of(), found, "master keys still in memory after close()");
    }

    @Test
    @DisplayName("closing a transport leaves no session encryption key in memory")
    void sessionKeys() throws Exception {
        var keys = new String[4];
        var transports = open(keys, List.of());
        for (var transport : transports) {
            transport.close();
        }
        var found = findInLiveHeap(sessionKey(keys[0], keys[1], 0), sessionKey(keys[2], keys[3], 0),
                sessionKey(keys[0], keys[1], 3), sessionKey(keys[2], keys[3], 3));
        Reference.reachabilityFence(transports);
        assertEquals(List.of(), found, "session keys still in memory after close()");
    }

    /// Opens two SDES transports wired to each other, sends RTP and RTCP each way, and returns them; `keys` receives
    /// the master key and salt of the left line, then those of the right one, in hexadecimal.
    private static List<SrtpTransport> open(String[] keys, List<String> parameters) throws IOException {
        var random = new SecureRandom();
        var leftMaterial = new byte[SUITE.masterKeyLength() + SUITE.masterSaltLength()];
        var rightMaterial = new byte[leftMaterial.length];
        random.nextBytes(leftMaterial);
        random.nextBytes(rightMaterial);
        var left = new SdesCrypto(1, SUITE, leftMaterial, parameters);
        var right = new SdesCrypto(1, SUITE, rightMaterial, parameters);
        var hex = HexFormat.of();
        keys[0] = hex.formatHex(leftMaterial, 0, SUITE.masterKeyLength());
        keys[1] = hex.formatHex(leftMaterial, SUITE.masterKeyLength(), leftMaterial.length);
        keys[2] = hex.formatHex(rightMaterial, 0, SUITE.masterKeyLength());
        keys[3] = hex.formatHex(rightMaterial, SUITE.masterKeyLength(), rightMaterial.length);
        Arrays.fill(leftMaterial, (byte) 0);
        Arrays.fill(rightMaterial, (byte) 0);
        var leftWire = new Wire();
        var rightWire = new Wire();
        var leftTransport = SrtpTransport.sdes(leftWire, left, right);
        var rightTransport = SrtpTransport.sdes(rightWire, right, left);
        var delivered = new int[1];
        leftTransport.setRtpReceiver((packet, arrival) -> delivered[0]++);
        leftTransport.setRtcpReceiver((packet, arrival) -> delivered[0]++);
        rightTransport.setRtpReceiver((packet, arrival) -> delivered[0]++);
        rightTransport.setRtcpReceiver((packet, arrival) -> delivered[0]++);
        leftTransport.sendRtp(SrtpTransportTest.withTailroom(SrtpTransportTest.rtp(1, 1, 40), 32));
        leftTransport.sendRtcp(SrtpTransportTest.withTailroom(SrtpTransportTest.senderReport(1), 32));
        rightTransport.sendRtp(SrtpTransportTest.withTailroom(SrtpTransportTest.rtp(2, 1, 40), 32));
        rightTransport.sendRtcp(SrtpTransportTest.withTailroom(SrtpTransportTest.senderReport(2), 32));
        for (var packet : leftWire.sent) {
            rightWire.receiver.receive(packet, 0);
        }
        for (var packet : rightWire.sent) {
            leftWire.receiver.receive(packet, 0);
        }
        assertEquals(4, delivered[0], "every packet authenticated");
        return List.of(leftTransport, rightTransport);
    }

    /// {@return the session encryption key RFC 3711 section 4.3 derives with `label` from a master key and salt, in
    /// hexadecimal}
    private static String sessionKey(String masterKey, String masterSalt, int label) throws Exception {
        var iv = new byte[16];
        var salt = HexFormat.of().parseHex(masterSalt);
        System.arraycopy(salt, 0, iv, 0, salt.length);
        iv[7] ^= (byte) label;
        var cipher = Cipher.getInstance("AES/CTR/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(HexFormat.of().parseHex(masterKey), "AES"),
                new IvParameterSpec(iv));
        var key = cipher.doFinal(new byte[SUITE.masterKeyLength()]);
        try {
            return HexFormat.of().formatHex(key);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    /// {@return the patterns, given in hexadecimal so that no byte array of the test holds them while the heap is
    /// dumped, that a dump of the live heap holds}
    private static List<String> findInLiveHeap(String... patterns) throws IOException {
        var dump = Files.createTempDirectory("srtp-keys").resolve("heap.hprof");
        try {
            ManagementFactory.getPlatformMXBean(HotSpotDiagnosticMXBean.class).dumpHeap(dump.toString(), true);
            var found = new ArrayList<String>();
            for (var pattern : patterns) {
                var bytes = HexFormat.of().parseHex(pattern);
                if (contains(dump, bytes)) {
                    found.add(pattern);
                }
                Arrays.fill(bytes, (byte) 0);
            }
            return found;
        } finally {
            Files.deleteIfExists(dump);
            Files.deleteIfExists(dump.getParent());
        }
    }

    /// {@return whether the file holds `pattern`}
    private static boolean contains(Path file, byte[] pattern) throws IOException {
        try (var input = Files.newInputStream(file)) {
            var buffer = new byte[1 << 20];
            var carry = 0;
            int read;
            while ((read = input.read(buffer, carry, buffer.length - carry)) > 0) {
                var end = carry + read;
                outer:
                for (var i = 0; i + pattern.length <= end; i++) {
                    for (var j = 0; j < pattern.length; j++) {
                        if (buffer[i + j] != pattern[j]) {
                            continue outer;
                        }
                    }
                    return true;
                }
                carry = Math.min(pattern.length - 1, end);
                System.arraycopy(buffer, end - carry, buffer, 0, carry);
            }
            return false;
        }
    }
}
