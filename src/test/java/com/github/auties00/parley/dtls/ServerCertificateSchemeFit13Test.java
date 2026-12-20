package com.github.auties00.parley.dtls;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/// A DTLS 1.3 server with several certificates must present the first one that can sign under the DTLS 1.3 rules with
/// a scheme the client lists: RSA only with PSS, an ECDSA scheme only with the key of its curve (RFC 8446 section
/// 4.2.3). A certificate that fits the client's list only under the DTLS 1.2 rules must be skipped for the next one,
/// as [DtlsConfig#certificates()] documents ("a server picks the first whose key type suits ... the client").
@DisplayName("A DTLS 1.3 server with several certificates")
class ServerCertificateSchemeFit13Test {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();

    private static final DtlsCertificate RSA = DtlsCertificate.generateRsa();

    private static final DtlsCertificate P256 = DtlsCertificate.generateEcdsa();

    @Test
    @DisplayName("skips an RSA certificate for a client that lists no PSS scheme, and presents its ECDSA one")
    void rsaWithoutPss() throws Exception {
        // ecdsa_secp256r1_sha256 and rsa_pkcs1_sha256: the latter may be listed for certificate signatures, but no
        // DTLS 1.3 handshake message is ever signed with it
        var server = answer(List.of(RSA, P256), 0x0403, 0x0401);
        assertEquals(P256.certificate(), server.localCertificate.certificate(),
                "the server chose the RSA certificate, which it cannot sign a DTLS 1.3 CertificateVerify with");
    }

    @Test
    @DisplayName("skips a P-384 certificate for a client that lists only ecdsa_secp256r1_sha256, and presents its P-256 one")
    void curveBoundEcdsa() throws Exception {
        var p384 = p384();
        var server = answer(List.of(p384, P256), 0x0403, 0x0804);
        assertEquals(P256.certificate(), server.localCertificate.certificate(),
                "the server chose the P-384 certificate, which ecdsa_secp256r1_sha256 cannot sign with in DTLS 1.3");
    }

    /// Hands a DTLS 1.3 server with `certificates` this library's own ClientHello, rewritten to list only `schemes`
    /// in `signature_algorithms`, and returns the server once it answered with its flight.
    private static ServerHandshake answer(List<DtlsCertificate> certificates, int... schemes) throws Exception {
        var hello = Hello.parse(clientHello().body());
        var list = new TlsWriter();
        var mark = list.open16();
        for (var scheme : schemes) {
            list.u16(scheme);
        }
        list.close(mark);
        hello.extensions().put(Handshake.EXT_SIGNATURE_ALGORITHMS, list.toByteArray());
        var wire = new Wire();
        var connection = new DtlsConnection(wire, DtlsConfig.of(certificates.getFirst()).withCertificates(certificates)
                .withVersions(Set.of(DtlsVersion.DTLS_1_3)).withCookieExchange(false));
        var server = new ServerHandshake(connection, DtlsCertificateVerifier.fingerprints(CLIENT.fingerprints()), true);
        server.onMessage(new HandshakeMessage(HandshakeMessage.CLIENT_HELLO, 0, hello.encode()), 0);
        assertFalse(wire.sent.isEmpty(), "the server sent no flight");
        return server;
    }

    /// {@return a self-signed certificate with a P-384 key, built through the private self-signing helper}
    private static DtlsCertificate p384() throws Exception {
        var now = ZonedDateTime.now(ZoneOffset.UTC).truncatedTo(ChronoUnit.SECONDS);
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp384r1"));
        var selfSigned = DtlsCertificate.class.getDeclaredMethod("selfSigned", KeyPair.class, String.class,
                byte[].class, ZonedDateTime.class, ZonedDateTime.class);
        selfSigned.setAccessible(true);
        var identifier = DtlsCertificate.class.getDeclaredField("ECDSA_SHA256");
        identifier.setAccessible(true);
        var generated = (DtlsCertificate) selfSigned.invoke(null, generator.generateKeyPair(), "SHA256withECDSA",
                identifier.get(null), now, now.plusDays(1));
        // imported the way an application loads its own certificate
        return DtlsCertificate.of(generated.privateKey(), generated.certificate());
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

    /// {@return the ClientHello a DTLS 1.3 client of this library sends first}
    private static HandshakeMessage clientHello() throws Exception {
        var wire = new Wire();
        var connection = new DtlsConnection(wire, DtlsConfig.of(CLIENT).withVersions(Set.of(DtlsVersion.DTLS_1_3)));
        new ClientHandshake(connection, DtlsCertificateVerifier.fingerprints(P256.fingerprints()), true).start();
        var datagram = wire.sent.getFirst();
        // one unfragmented handshake record: 13-byte record header, 12-byte handshake header
        var body = Arrays.copyOfRange(datagram, 25, datagram.length);
        return new HandshakeMessage(HandshakeMessage.CLIENT_HELLO, 0, body);
    }
}
