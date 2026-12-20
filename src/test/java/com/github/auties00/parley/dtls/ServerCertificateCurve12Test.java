package com.github.auties00.parley.dtls;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECKey;
import java.security.spec.ECGenParameterSpec;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A DTLS 1.2 server that negotiates an `ECDHE_ECDSA` suite must present an ECDSA certificate whose curve the client
/// listed in `supported_groups`: RFC 8422 section 5.1 says a server "MUST NOT negotiate the use of an ECC cipher suite
/// unless [it] can complete the handshake while respecting the choice of curves specified by the client", and a
/// BoringSSL client (Chrome) refuses any other with `bad_ecc_cert`. With a P-384 and a P-256 certificate and a client
/// that lists only X25519 and P-256 (as every client without P-384 does), the server must present its P-256 one, as
/// [DtlsConfig#certificates()] documents ("a server picks the first whose key type suits a cipher suite the client
/// offers").
@DisplayName("A DTLS 1.2 server with ECDSA certificates on several curves")
class ServerCertificateCurve12Test {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();

    private static final DtlsCertificate P256 = DtlsCertificate.generateEcdsa();

    @Test
    @DisplayName("presents the certificate on a curve the client's supported_groups lists")
    void curveTheClientSupports() throws Exception {
        var p384 = ecdsa("secp384r1");
        var hello = Hello.parse(clientHello().body());
        // x25519 and secp256r1 only
        hello.extensions().put(Handshake.EXT_SUPPORTED_GROUPS, new TlsWriter().u16(4).u16(29).u16(23).toByteArray());
        var wire = new Wire();
        var certificates = List.of(p384, P256);
        var connection = new DtlsConnection(wire, DtlsConfig.of(p384).withCertificates(certificates)
                .withVersions(Set.of(DtlsVersion.DTLS_1_2)).withCookieExchange(false));
        var server = new ServerHandshake(connection, DtlsCertificateVerifier.fingerprints(CLIENT.fingerprints()), true);
        server.onMessage(new HandshakeMessage(HandshakeMessage.CLIENT_HELLO, 0, hello.encode()), 0);
        assertFalse(wire.sent.isEmpty(), "the server sent no flight");
        var presented = server.localCertificate.certificate();
        var bits = ((ECKey) presented.getPublicKey()).getParams().getCurve().getField().getFieldSize();
        assertEquals(256, bits, "the server presented its certificate on a " + bits
                + "-bit curve to a client whose supported_groups lists only x25519 and secp256r1");
        assertEquals(P256.certificate(), presented);
    }

    @Test
    @DisplayName("fails with handshake_failure when no certificate is on a curve the client lists")
    void noCurveTheClientSupports() throws Exception {
        var p384 = ecdsa("secp384r1");
        var hello = Hello.parse(clientHello().body());
        // x25519 and secp256r1 only
        hello.extensions().put(Handshake.EXT_SUPPORTED_GROUPS, new TlsWriter().u16(4).u16(29).u16(23).toByteArray());
        var wire = new Wire();
        var connection = new DtlsConnection(wire, DtlsConfig.of(p384)
                .withVersions(Set.of(DtlsVersion.DTLS_1_2)).withCookieExchange(false));
        var server = new ServerHandshake(connection, DtlsCertificateVerifier.fingerprints(CLIENT.fingerprints()), true);
        var failure = assertThrows(DtlsException.class, () -> server.onMessage(
                new HandshakeMessage(HandshakeMessage.CLIENT_HELLO, 0, hello.encode()), 0));
        assertEquals(Optional.of(DtlsAlert.HANDSHAKE_FAILURE), failure.alert());
        assertTrue(wire.sent.isEmpty(), "the server sent a flight");
    }

    /// {@return a self-signed certificate with a key on `curve`, built through the private self-signing helper and
    /// imported the way an application loads its own certificate}
    private static DtlsCertificate ecdsa(String curve) throws Exception {
        var now = ZonedDateTime.now(ZoneOffset.UTC).truncatedTo(ChronoUnit.SECONDS);
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec(curve));
        var selfSigned = DtlsCertificate.class.getDeclaredMethod("selfSigned", KeyPair.class, String.class,
                byte[].class, ZonedDateTime.class, ZonedDateTime.class);
        selfSigned.setAccessible(true);
        var identifier = DtlsCertificate.class.getDeclaredField("ECDSA_SHA256");
        identifier.setAccessible(true);
        var generated = (DtlsCertificate) selfSigned.invoke(null, generator.generateKeyPair(), "SHA256withECDSA",
                identifier.get(null), now, now.plusDays(1));
        return DtlsCertificate.of(generated.privateKey(), generated.certificate());
    }

    /// {@return the ClientHello a DTLS 1.2 client of this library sends first}
    private static HandshakeMessage clientHello() throws Exception {
        var wire = new Wire();
        var connection = new DtlsConnection(wire, DtlsConfig.of(CLIENT).withVersions(Set.of(DtlsVersion.DTLS_1_2)));
        new ClientHandshake(connection, DtlsCertificateVerifier.fingerprints(P256.fingerprints()), true).start();
        var datagram = wire.sent.getFirst();
        // one unfragmented handshake record: 13-byte record header, 12-byte handshake header
        var body = Arrays.copyOfRange(datagram, 25, datagram.length);
        return new HandshakeMessage(HandshakeMessage.CLIENT_HELLO, 0, body);
    }

    /// Records what the endpoint under test puts on the wire.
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
}
