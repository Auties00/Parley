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

/// `HandshakeReassembler` promises that an epoch 0 message "sent in several fragments completes once they all arrive
/// after the last forged fragment overlapping them". A forged fragment that covers the tail of the message and agrees
/// with the genuine first fragment where they overlap breaks it: the genuine first fragment completes the message with
/// the forged tail, the handshake refuses that message and expects it again, and the genuine second fragment then
/// starts a new partial message, which the next copy of the forged fragment replaces. So one forged fragment costs a
/// round of retransmissions, and a sender that repeats it (the DTLS 1.2 server certificate it copies travels in the
/// clear) keeps a DTLS 1.2 client from ever taking the server's fragmented `Certificate`.
@DisplayName("A forged epoch 0 fragment covering the tail of a fragmented message")
class ForgedTrailingFragmentTest {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();

    private static final DtlsCertificate SERVER = DtlsCertificate.generateRsa();

    @Test
    @DisplayName("does not keep the genuine fragments that all arrive after it from completing the message")
    void reassembler() throws Exception {
        // seed: the genuine message's bytes only fill it; a fixed seed keeps a failing forgery reproducible
        var random = new Random(46);
        var genuine = new byte[600];
        random.nextBytes(genuine);
        var forged = Arrays.copyOfRange(genuine, 100, 600);
        forged[forged.length - 1] ^= 1;
        var reassembler = new HandshakeReassembler();
        reassembler.relax();
        var released = new ArrayList<byte[]>();
        reassembler.offer(HandshakeMessage.CERTIFICATE, 600, 0, 100, forged, 0);
        drain(reassembler, genuine, released);
        // the genuine message in two fragments, both after the forged one
        reassembler.offer(HandshakeMessage.CERTIFICATE, 600, 0, 0, Arrays.copyOfRange(genuine, 0, 400), 0);
        drain(reassembler, genuine, released);
        reassembler.offer(HandshakeMessage.CERTIFICATE, 600, 0, 400, Arrays.copyOfRange(genuine, 400, 600), 0);
        drain(reassembler, genuine, released);
        assertTrue(released.stream().anyMatch(body -> Arrays.equals(body, genuine)),
                "the genuine message never completed; released " + released.size() + " other message(s)");
    }

    /// Releases the complete messages; one that is not the genuine message is refused by the handshake, which expects
    /// its message sequence number again, as the connection does for an epoch 0 message.
    private static void drain(HandshakeReassembler reassembler, byte[] genuine, ArrayList<byte[]> released) {
        Optional<HandshakeReassembler.Received> received;
        while ((received = reassembler.poll()).isPresent()) {
            var message = received.get().message();
            released.add(message.body().clone());
            if (!Arrays.equals(message.body(), genuine)) {
                reassembler.rewind(message.messageSeq());
                reassembler.refuse(message.messageSeq());
            }
        }
    }

    @Test
    @DisplayName("sent ahead of each copy of the server's fragmented Certificate, keeps a DTLS 1.2 client from taking it")
    void handshake() throws Exception {
        var timeout = Duration.ofSeconds(8);
        var body = Handshake.certificate12(SERVER);
        // the forged tail: the server's public certificate from offset 100, its last byte changed
        var tail = Arrays.copyOfRange(body, 100, body.length);
        tail[tail.length - 1] ^= 1;
        try (var link = new MemoryLink()) {
            // the server's certificate does not fit one 500-byte datagram, so it goes out in two fragments
            link.right.maxDatagramSize = 500;
            var client = DtlsTransport.over(link.left, DtlsConfig.of(CLIENT).withVersions(Set.of(DtlsVersion.DTLS_1_2)));
            var server = DtlsTransport.over(link.right, DtlsConfig.of(SERVER).withVersions(Set.of(DtlsVersion.DTLS_1_2)));
            // an on-path sender that sees the server send its certificate's first fragment gets a forged tail to
            // the client just before it, each time the server sends its flight
            var forged = new AtomicInteger();
            var sequence = new AtomicLong(5_000);
            link.right.dropFilter = datagram -> {
                // first record: 13-byte header, then the handshake type and, 6 bytes in, the 3-byte fragment offset
                if (datagram.length > 25 && datagram[0] == RecordLayer.HANDSHAKE
                        && datagram[13] == HandshakeMessage.CERTIFICATE
                        && datagram[19] == 0 && datagram[20] == 0 && datagram[21] == 0) {
                    var messageSeq = (datagram[17] & 0xFF) << 8 | (datagram[18] & 0xFF);
                    var fragment = new TlsWriter(12 + tail.length).u8(HandshakeMessage.CERTIFICATE)
                            .u24(body.length).u16(messageSeq).u24(100).u24(tail.length).bytes(tail).toByteArray();
                    link.right.inject(record(sequence.getAndIncrement(), fragment));
                    forged.incrementAndGet();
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
            assertTrue(forged.get() > 0, "the server never sent its certificate's first fragment");
            assertNull(clientError, "the client failed after " + forged.get() + " forged fragment(s)");
            assertNull(serverError.get(), "the server failed");
        }
    }

    /// {@return an epoch 0 DTLS 1.2 handshake record}
    private static byte[] record(long sequence, byte[] fragment) {
        return new TlsWriter(13 + fragment.length).u8(RecordLayer.HANDSHAKE).u16(DtlsVersion.DTLS_1_2.wireValue())
                .u16(0).u48(sequence).u16(fragment.length).bytes(fragment).toByteArray();
    }
}
