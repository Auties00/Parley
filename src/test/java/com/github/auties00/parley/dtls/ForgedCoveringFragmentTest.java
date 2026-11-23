package com.github.auties00.parley.dtls;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A genuine epoch 0 fragment that a buffered forged fragment covers and agrees with must still be recorded, so that
/// dropping the forged fragment when a later genuine one disagrees with it keeps the genuine bytes: the message
/// completes once every genuine fragment arrived after the forged one, and a DTLS 1.2 client still takes a
/// three-fragment `Certificate` with a forged fragment sent ahead of each copy.
@DisplayName("A forged epoch 0 fragment covering a whole genuine fragment and disagreeing past it")
class ForgedCoveringFragmentTest {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();

    private static final DtlsCertificate SERVER = DtlsCertificate.generateRsa();

    @Test
    @DisplayName("does not keep the genuine fragments that all arrive after it from completing the message")
    void reassembler() throws Exception {
        // seed: the genuine message's bytes only fill it; a fixed seed keeps a failing forgery reproducible
        var random = new Random(46);
        var genuine = new byte[600];
        random.nextBytes(genuine);
        // the genuine bytes 100 to 500, one of them changed in the last genuine fragment's range
        var forged = Arrays.copyOfRange(genuine, 100, 500);
        forged[450 - 100] ^= 1;
        var reassembler = new HandshakeReassembler();
        reassembler.relax();
        var released = new ArrayList<byte[]>();
        reassembler.offer(HandshakeMessage.CERTIFICATE, 600, 0, 100, forged, 0);
        // the genuine message in three fragments, all after the forged one
        for (var offset = 0; offset < 600; offset += 200) {
            reassembler.offer(HandshakeMessage.CERTIFICATE, 600, 0, offset,
                    Arrays.copyOfRange(genuine, offset, offset + 200), 0);
            Optional<HandshakeReassembler.Received> received;
            while ((received = reassembler.poll()).isPresent()) {
                released.add(received.get().message().body());
                reassembler.rewind(0);
            }
        }
        assertTrue(released.stream().anyMatch(body -> Arrays.equals(body, genuine)),
                "the genuine message never completed: " + reassembler.bufferedBytes() + " of 600 bytes held, "
                        + released.size() + " other message(s) released");
    }

    @Test
    @DisplayName("sent ahead of each copy of the server's three-fragment Certificate, keeps a DTLS 1.2 client from "
            + "taking it")
    void handshake() throws Exception {
        var timeout = Duration.ofSeconds(8);
        var body = Handshake.certificate12(SERVER);
        assertTrue(body.length > 600, "the certificate message is too short for the scenario");
        // the server's public certificate bytes 100 to 600, the one at 580 changed
        var forged = Arrays.copyOfRange(body, 100, 600);
        forged[580 - 100] ^= 1;
        try (var link = new MemoryLink()) {
            // the server's certificate goes out in three fragments: 0-275, 275-550 and 550 to its end
            link.right.maxDatagramSize = 300;
            var client = DtlsTransport.over(link.left, DtlsConfig.of(CLIENT).withVersions(Set.of(DtlsVersion.DTLS_1_2)));
            var server = DtlsTransport.over(link.right, DtlsConfig.of(SERVER).withVersions(Set.of(DtlsVersion.DTLS_1_2)));
            var injected = new AtomicInteger();
            var sequence = new AtomicLong(5_000);
            link.right.dropFilter = datagram -> {
                // first record: 13-byte header, then the handshake type and, 6 bytes in, the 3-byte fragment offset
                if (datagram.length > 25 && datagram[0] == RecordLayer.HANDSHAKE
                        && datagram[13] == HandshakeMessage.CERTIFICATE
                        && datagram[19] == 0 && datagram[20] == 0 && datagram[21] == 0) {
                    var messageSeq = (datagram[17] & 0xFF) << 8 | (datagram[18] & 0xFF);
                    var fragment = new TlsWriter(12 + forged.length).u8(HandshakeMessage.CERTIFICATE)
                            .u24(body.length).u16(messageSeq).u24(100).u24(forged.length).bytes(forged).toByteArray();
                    link.right.inject(record(sequence.getAndIncrement(), fragment));
                    injected.incrementAndGet();
                }
                return false;
            };
            var serverError = new AtomicReference<Throwable>();
            var serverThread = Thread.ofVirtual().start(() -> {
                try {
                    server.handshake(DtlsRole.SERVER, CLIENT.fingerprints(), timeout);
                } catch (Throwable throwable) {
                    serverError.set(throwable);
                }
            });
            Throwable clientError = null;
            try {
                client.handshake(DtlsRole.CLIENT, SERVER.fingerprints(), timeout);
            } catch (Throwable throwable) {
                clientError = throwable;
            } finally {
                serverThread.join(timeout.toMillis() * 2);
                client.close();
                server.close();
            }
            assertTrue(injected.get() > 0, "the server never sent its certificate's first fragment");
            assertNull(clientError, "the client failed after " + injected.get() + " forged fragment(s)");
            assertNull(serverError.get(), "the server failed");
        }
    }

    /// {@return an epoch 0 DTLS 1.2 handshake record}
    private static byte[] record(long sequence, byte[] fragment) {
        return new TlsWriter(13 + fragment.length).u8(RecordLayer.HANDSHAKE).u16(DtlsVersion.DTLS_1_2.wireValue())
                .u16(0).u48(sequence).u16(fragment.length).bytes(fragment).toByteArray();
    }
}
