package com.github.auties00.parley.dtls;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A DTLS 1.3 ClientHello whose `legacy_compression_methods` is not exactly one zero byte must be refused with
/// `illegal_parameter` (RFC 8446 section 4.1.2, which RFC 9147 section 5.3 keeps for DTLS 1.3).
@DisplayName("A DTLS 1.3 ClientHello with legacy_compression_methods other than a single zero")
class ServerTls13CompressionMethodsTest {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();

    private static final DtlsCertificate SERVER = DtlsCertificate.generateEcdsa();

    @Test
    @DisplayName("is refused by the server with illegal_parameter (RFC 8446 section 4.1.2)")
    void refused() throws Exception {
        var original = Hello.parse(clientHello(Set.of(DtlsVersion.DTLS_1_3)).body());
        // DEFLATE and null: allowed in DTLS 1.2, forbidden in a DTLS 1.3 ClientHello
        var hello = new Hello(original.prefix(), new byte[]{1, 0}, original.extensions());
        var wire = new Wire();
        var connection = new DtlsConnection(wire, DtlsConfig.of(SERVER).withVersions(Set.of(DtlsVersion.DTLS_1_3))
                .withCookieExchange(false));
        var server = new ServerHandshake(connection, DtlsCertificateVerifier.fingerprints(CLIENT.fingerprints()), true);
        var message = new HandshakeMessage(HandshakeMessage.CLIENT_HELLO, 0, hello.encode());
        var failure = assertThrows(DtlsException.class, () -> server.onMessage(message, 0),
                () -> "the server accepted the ClientHello and sent " + wire.sent.size() + " datagram(s) of its flight");
        assertEquals(Optional.of(DtlsAlert.ILLEGAL_PARAMETER), failure.alert(), failure.getMessage());
        assertTrue(wire.sent.isEmpty(), "the server answered the refused ClientHello");
    }

    /// Records what the server under test puts on the wire.
    private static final class Wire implements DatagramTransport {
        private final List<byte[]> sent = new ArrayList<>();

        @Override
        public void send(ByteBuffer datagram) {
            var bytes = new byte[datagram.remaining()];
            datagram.duplicate().get(bytes);
            sent.add(bytes);
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
        }

        @Override
        public int maxDatagramSize() {
            return 1500;
        }

        @Override
        public void close() {
        }
    }

    /// The parts of a ClientHello body this test rewrites.
    private record Hello(byte[] prefix, byte[] compression, LinkedHashMap<Integer, byte[]> extensions) {
        static Hello parse(byte[] body) throws DtlsException {
            var reader = new TlsReader(body);
            reader.skip(2 + 32);
            reader.vector8();
            reader.vector8();
            reader.vector16();
            var prefix = Arrays.copyOf(body, reader.position());
            var compression = reader.vector8();
            var extensions = new LinkedHashMap<Integer, byte[]>();
            var list = reader.sub16();
            while (list.hasRemaining()) {
                extensions.put(list.u16(), list.vector16());
            }
            return new Hello(prefix, compression, extensions);
        }

        byte[] encode() {
            var writer = new TlsWriter(512).bytes(prefix).vector8(compression);
            var mark = writer.open16();
            for (var entry : extensions.entrySet()) {
                writer.u16(entry.getKey()).vector16(entry.getValue());
            }
            writer.close(mark);
            return writer.toByteArray();
        }
    }

    /// {@return the ClientHello a client of this library sends first, with the versions given}
    private static HandshakeMessage clientHello(Set<DtlsVersion> versions) throws Exception {
        var wire = new Wire();
        var connection = new DtlsConnection(wire, DtlsConfig.of(CLIENT).withVersions(versions));
        new ClientHandshake(connection, DtlsCertificateVerifier.fingerprints(SERVER.fingerprints()), true).start();
        var datagram = wire.sent.getFirst();
        // one unfragmented handshake record: 13-byte record header, 12-byte handshake header
        var body = Arrays.copyOfRange(datagram, 25, datagram.length);
        return new HandshakeMessage(HandshakeMessage.CLIENT_HELLO, 0, body);
    }
}
