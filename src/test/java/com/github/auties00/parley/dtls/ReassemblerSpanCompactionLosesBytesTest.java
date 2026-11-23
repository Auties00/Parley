package com.github.auties00.parley.dtls;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Duration;
import java.util.Arrays;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that an epoch 0 message holding 64 fragment spans, the most it remembers, still completes from one whole
/// fragment: the span dropped to make room must not take with it bytes the incoming fragment covers, or the message
/// stays one byte short and every retransmission is skipped as already held. 64 one-byte fragments of a message whose
/// content is public, such as the DTLS 1.2 Certificate of a peer whose certificate was seen before, would otherwise
/// block the handshake for good.
@DisplayName("An epoch 0 message buffered as 64 fragment spans")
class ReassemblerSpanCompactionLosesBytesTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(8);

    @Test
    @DisplayName("completes when the whole message arrives in one fragment, and when it is sent again")
    void wholeMessageAfterSixtyFourSpans() throws Exception {
        var body = new byte[300];
        // seed: any message body shows the lost bytes; a fixed one keeps the failure reproducible
        new Random(45).nextBytes(body);
        var reassembler = new HandshakeReassembler();
        // 64 one-byte fragments of the genuine message that do not touch each other
        for (var index = 0; index < 64; index++) {
            var offset = 2 * index;
            assertEquals(HandshakeReassembler.Result.ACCEPTED, reassembler.offer(HandshakeMessage.CLIENT_HELLO,
                    body.length, 0, offset, Arrays.copyOfRange(body, offset, offset + 1), 0));
        }
        assertTrue(reassembler.poll().isEmpty());
        // the genuine message, whole, and then twice more as the peer's retransmissions
        for (var attempt = 0; attempt < 3; attempt++) {
            reassembler.offer(HandshakeMessage.CLIENT_HELLO, body.length, 0, 0, body.clone(), 0);
        }
        var released = reassembler.poll();
        assertTrue(released.isPresent(), "the message was sent whole three times and is still incomplete: "
                + reassembler.bufferedBytes() + " of " + body.length + " bytes held");
        assertArrayEquals(body, released.get().message().body());
    }

    @ParameterizedTest(name = "{0} forged fragments")
    @ValueSource(ints = {63, 64})
    @DisplayName("lets a DTLS 1.2 handshake complete after one forged datagram of one-byte fragments of the client's Certificate")
    void forgedFragmentsOfKnownCertificate(int count) throws Exception {
        var clientCertificate = DtlsCertificate.generateEcdsa();
        var serverCertificate = DtlsCertificate.generateEcdsa();
        var clientConfig = DtlsConfig.of(clientCertificate).withVersions(Set.of(DtlsVersion.DTLS_1_2))
                .withInitialRetransmit(Duration.ofMillis(100));
        var serverConfig = DtlsConfig.of(serverCertificate).withInitialRetransmit(Duration.ofMillis(100));
        // what the sender knows: the client's certificate, which is public (every DTLS 1.2 handshake of the client
        // shows it, and a certificate serves many associations), so the whole Certificate message it will send
        var certificate = Handshake.certificate12(clientCertificate);
        var forged = forgedDatagram(certificate, count);

        try (var link = new MemoryLink()) {
            var client = DtlsTransport.over(link.left, clientConfig);
            var server = DtlsTransport.over(link.right, serverConfig);
            // the forged datagram reaches the server once, while its first flight travels to the client
            var injected = new AtomicBoolean();
            link.right.dropFilter = datagram -> {
                if (datagram.length > 13 && datagram[13] == HandshakeMessage.SERVER_HELLO
                        && injected.compareAndSet(false, true)) {
                    link.left.inject(forged);
                }
                return false;
            };
            var serverFailure = new AtomicReference<Throwable>();
            var thread = Thread.ofVirtual().start(() -> {
                try {
                    server.handshake(DtlsRole.SERVER, clientCertificate.fingerprints(), TIMEOUT);
                } catch (Throwable throwable) {
                    serverFailure.set(throwable);
                }
            });
            Throwable clientFailure = null;
            try {
                client.handshake(DtlsRole.CLIENT, serverCertificate.fingerprints(), TIMEOUT);
            } catch (DtlsException exception) {
                clientFailure = exception;
            }
            thread.join(TIMEOUT.toMillis() + 2000);
            try {
                assertTrue(injected.get(), "the forged datagram was never sent");
                assertNull(serverFailure.get(), () -> "the server's handshake failed after the client sent "
                        + link.left.sent.size() + " datagrams");
                assertNull(clientFailure, "the client's handshake failed");
                assertEquals(DtlsState.CONNECTED, server.state());
            } finally {
                client.close();
                server.close();
            }
        }
    }

    /// {@return one epoch 0 handshake record holding `count` one-byte fragments, two bytes apart, of the Certificate
    /// message a DTLS 1.2 client sends with message sequence 2, after its two hellos}
    private static byte[] forgedDatagram(byte[] certificate, int count) {
        var fragments = new TlsWriter(13 * count);
        for (var index = 0; index < count; index++) {
            var offset = 2 * index;
            fragments.u8(HandshakeMessage.CERTIFICATE).u24(certificate.length).u16(2).u24(offset).u24(1)
                    .u8(certificate[offset]);
        }
        var payload = fragments.toByteArray();
        return new TlsWriter(13 + payload.length).u8(RecordLayer.HANDSHAKE).u16(0xFEFD).u16(0).u48(7).u16(payload.length)
                .bytes(payload).toByteArray();
    }
}
