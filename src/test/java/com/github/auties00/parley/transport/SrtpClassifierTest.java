package com.github.auties00.parley.transport;

import com.github.auties00.parley.dtls.MemoryLink;
import com.github.auties00.parley.net.PacketClassifier;
import com.github.auties00.parley.sdp.SdesCrypto;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers how an SDES-keyed [SrtpTransport] tells the datagrams of its path apart through the classifier of its
/// options: datagrams that are not RTP or RTCP are counted as malformed by default and reach the other receiver once
/// one is set, while media still unprotects.
@DisplayName("SrtpTransport classifier")
class SrtpClassifierTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(5);
    private static final int CONTROL = PacketClassifier.CUSTOM_BASE;

    private static SrtpTransport[] pair(MemoryLink link, SrtpOptions options) {
        var first = SdesCrypto.generate(1, SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80);
        var second = SdesCrypto.generate(1, SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80);
        return new SrtpTransport[]{SrtpTransport.sdes(link.left, first, second, options),
                SrtpTransport.sdes(link.right, second, first, options)};
    }

    private static void awaitMalformed(SrtpTransport transport, long count) throws InterruptedException {
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (transport.statistics().malformedPackets() < count && System.nanoTime() < deadline) {
            Thread.sleep(5);
        }
        assertEquals(count, transport.statistics().malformedPackets());
    }

    @Test
    @DisplayName("counts a datagram outside the RTP range as malformed while no other receiver is set")
    void defaults() throws Exception {
        try (var link = new MemoryLink()) {
            var transports = pair(link, SrtpOptions.DEFAULT);
            link.left.inject(new byte[]{0x01, 0x01, 0, 0});
            link.left.inject(new byte[]{0x09, 1, 2, 3});
            awaitMalformed(transports[1], 2);
            transports[0].close();
            transports[1].close();
        }
    }

    @Test
    @DisplayName("hands the other classes to the other receiver unchanged and keeps unprotecting media")
    void other() throws Exception {
        var classifier = PacketClassifier.builder(PacketClassifier.RFC7983).route(0x09, 0x09, CONTROL).build();
        try (var link = new MemoryLink()) {
            var transports = pair(link, SrtpOptions.DEFAULT.withClassifier(classifier));
            var others = new LinkedBlockingQueue<byte[]>();
            var media = new LinkedBlockingQueue<byte[]>();
            transports[1].setOtherReceiver((packet, _) -> {
                var bytes = new byte[packet.remaining()];
                packet.get(bytes);
                others.add(bytes);
            });
            transports[1].setRtpReceiver((packet, _) -> media.add(new byte[packet.remaining()]));
            var control = new byte[]{0x09, 1, 2, 3};
            link.left.inject(control);
            assertArrayEquals(control, others.poll(5, TimeUnit.SECONDS));
            var rtp = ByteBuffer.allocate(40).put((byte) 0x80).put((byte) 111).putShort((short) 1).putInt(960)
                    .putInt(0x1234).flip();
            transports[0].sendRtp(rtp);
            assertTrue(media.poll(5, TimeUnit.SECONDS) != null, "media still unprotects");
            assertNull(others.poll(50, TimeUnit.MILLISECONDS));
            assertEquals(0, transports[1].statistics().malformedPackets());
            assertEquals(classifier, SrtpOptions.DEFAULT.withClassifier(classifier).classifier());
            transports[0].close();
            transports[1].close();
        }
    }

    @Test
    @DisplayName("unprotects only the class the classifier calls RTP")
    void narrowed() throws Exception {
        var classifier = PacketClassifier.builder(PacketClassifier.RFC7983).unroute(128, 191).build();
        try (var link = new MemoryLink()) {
            var transports = pair(link, SrtpOptions.DEFAULT.withClassifier(classifier));
            var media = new LinkedBlockingQueue<byte[]>();
            transports[1].setRtpReceiver((packet, _) -> media.add(new byte[packet.remaining()]));
            var rtp = ByteBuffer.allocate(40).put((byte) 0x80).put((byte) 111).putShort((short) 1).putInt(960)
                    .putInt(0x1234).flip();
            transports[0].sendRtp(rtp);
            awaitMalformed(transports[1], 1);
            assertNull(media.poll(50, TimeUnit.MILLISECONDS));
            transports[0].close();
            transports[1].close();
        }
    }
}
