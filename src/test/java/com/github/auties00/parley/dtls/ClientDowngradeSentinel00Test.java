package com.github.auties00.parley.dtls;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// A client offering DTLS 1.3 that receives a DTLS 1.2 `ServerHello` must check that the last eight bytes of the
/// server random are neither downgrade sentinel, `DOWNGRD\x01` nor `DOWNGRD\x00`, and abort with `illegal_parameter`
/// on either (RFC 8446 section 4.1.3, which RFC 9147 section 5.3 applies to DTLS 1.2 and DTLS 1.0).
@DisplayName("A client offering DTLS 1.3 given a DTLS 1.2 ServerHello carrying a downgrade sentinel")
class ClientDowngradeSentinel00Test {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();

    private static final DtlsCertificate SERVER = DtlsCertificate.generateEcdsa();

    @ParameterizedTest(name = "last byte 0x0{0}")
    @ValueSource(ints = {1, 0})
    @DisplayName("aborts with illegal_parameter for either sentinel (RFC 8446 section 4.1.3)")
    void refused(int lastByte) throws Exception {
        var clientConnection = new DtlsConnection(new Sink(), DtlsConfig.of(CLIENT)
                .withVersions(EnumSet.allOf(DtlsVersion.class)));
        var client = new ClientHandshake(clientConnection, DtlsCertificateVerifier.fingerprints(SERVER.fingerprints()), true);
        client.start();
        // a DTLS 1.2-only server answers the hello, so its random carries no sentinel of its own
        var serverConnection = new DtlsConnection(new Sink(), DtlsConfig.of(SERVER)
                .withVersions(Set.of(DtlsVersion.DTLS_1_2)).withCookieExchange(false));
        var server = new ServerHandshake(serverConnection, DtlsCertificateVerifier.fingerprints(CLIENT.fingerprints()), true);
        var hello = HandshakeDriver.flight(clientConnection).getFirst();
        server.onMessage(hello.message(), hello.epoch());
        var serverHello = HandshakeDriver.flight(serverConnection).getFirst().message();
        assertEquals(HandshakeMessage.SERVER_HELLO, serverHello.type());
        var body = serverHello.body().clone();
        // legacy_version(2) || random(32): the sentinel is the random's last eight bytes
        var sentinel = HexFormat.of().parseHex("444F574E475244" + "0" + lastByte);
        System.arraycopy(sentinel, 0, body, 2 + 24, 8);
        var downgraded = new HandshakeMessage(serverHello.type(), serverHello.messageSeq(), body);
        var failure = assertThrows(DtlsException.class, () -> client.onMessage(downgraded, 0),
                "the client accepted a DTLS 1.2 ServerHello whose random ends with DOWNGRD\\x0" + lastByte);
        assertEquals(Optional.of(DtlsAlert.ILLEGAL_PARAMETER), failure.alert(), failure.getMessage());
    }

    /// A lower transport that drops what it is given.
    private static final class Sink implements DatagramTransport {
        @Override
        public void send(ByteBuffer datagram) {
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
}
