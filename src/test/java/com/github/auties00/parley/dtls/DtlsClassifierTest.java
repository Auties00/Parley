package com.github.auties00.parley.dtls;

import com.github.auties00.parley.net.PacketClassifier;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/// Covers the classifier of a [DtlsConfig]: after a real handshake over an in-memory link, a custom class reaches the
/// non-DTLS receiver beside RTP, while the standard classes other than DTLS and RTP stay dropped.
@DisplayName("DtlsTransport classifier")
class DtlsClassifierTest {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();
    private static final DtlsCertificate SERVER = DtlsCertificate.generateEcdsa();
    private static final int CONTROL = PacketClassifier.CUSTOM_BASE;

    private static LinkedBlockingQueue<byte[]> collect(DtlsTransport transport) {
        var received = new LinkedBlockingQueue<byte[]>();
        transport.setNonDtlsReceiver((packet, _) -> {
            var bytes = new byte[packet.remaining()];
            packet.get(bytes);
            received.add(bytes);
        });
        return received;
    }

    @Test
    @DisplayName("hands a custom class to the non-DTLS receiver and keeps dropping STUN")
    void custom() throws Exception {
        var classifier = PacketClassifier.builder(PacketClassifier.RFC7983).route(0x09, 0x09, CONTROL).build();
        var config = DtlsConfig.of(SERVER).withClassifier(classifier);
        assertEquals(classifier, config.classifier());
        try (var pair = DtlsTransportTest.connect(new MemoryLink(), DtlsConfig.of(CLIENT), config)) {
            var received = collect(pair.server());
            var control = new byte[]{0x09, 7, 7};
            pair.link().left.inject(control);
            assertArrayEquals(control, received.poll(5, TimeUnit.SECONDS));
            pair.link().left.inject(new byte[]{0x01, 0x01, 0, 0});
            assertNull(received.poll(200, TimeUnit.MILLISECONDS));
            var rtp = new byte[]{(byte) 0x80, 0x60, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 42};
            pair.client().mediaPath().send(ByteBuffer.wrap(rtp));
            assertArrayEquals(rtp, received.poll(5, TimeUnit.SECONDS));
        }
    }

    @Test
    @DisplayName("drops the byte a custom class would take under the default RFC 7983 classifier")
    void defaults() throws Exception {
        try (var pair = DtlsTransportTest.connect(new MemoryLink(), DtlsConfig.of(CLIENT), DtlsConfig.of(SERVER))) {
            var received = collect(pair.server());
            pair.link().left.inject(new byte[]{0x09, 7, 7});
            assertNull(received.poll(200, TimeUnit.MILLISECONDS));
            assertEquals(PacketClassifier.RFC7983, DtlsConfig.of(CLIENT).classifier());
        }
    }
}
