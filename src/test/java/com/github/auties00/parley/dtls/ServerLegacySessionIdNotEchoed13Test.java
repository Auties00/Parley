package com.github.auties00.parley.dtls;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/// DTLS 1.3 does not use the TLS 1.3 middlebox compatibility mode: RFC 9147 section 5 says "DTLS servers MUST NOT
/// echo the legacy_session_id value from the client", so a DTLS 1.3 `ServerHello` or `HelloRetryRequest` answering a
/// `ClientHello` that carries a cached pre-DTLS 1.3 session id (RFC 9147 section 5.3) has an empty
/// `legacy_session_id_echo`; RFC 8446 section 4.1.3, which requires the echo in TLS 1.3, does not apply.
@DisplayName("A DTLS 1.3 server answering a ClientHello with a legacy_session_id")
class ServerLegacySessionIdNotEchoed13Test {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();

    private static final DtlsCertificate SERVER = DtlsCertificate.generateEcdsa();

    @ParameterizedTest(name = "cookie exchange {0}")
    @ValueSource(booleans = {false, true})
    @DisplayName("does not echo it in its ServerHello or HelloRetryRequest (RFC 9147 section 5)")
    void notEchoed(boolean cookieExchange) throws Exception {
        var sessionId = new byte[32];
        for (var index = 0; index < sessionId.length; index++) {
            sessionId[index] = (byte) (0xA0 + index);
        }
        var hello = withSessionId(clientHello().body(), sessionId);
        var wire = new Wire();
        var connection = new DtlsConnection(wire, DtlsConfig.of(SERVER).withVersions(Set.of(DtlsVersion.DTLS_1_3))
                .withCookieExchange(cookieExchange));
        var server = new ServerHandshake(connection, DtlsCertificateVerifier.fingerprints(CLIENT.fingerprints()), true);
        server.onMessage(new HandshakeMessage(HandshakeMessage.CLIENT_HELLO, 0, hello), 0);
        assertFalse(wire.sent.isEmpty(), "the server sent nothing");
        var datagram = wire.sent.getFirst();
        // one unfragmented epoch 0 handshake record: 13-byte record header, 12-byte handshake header
        assertEquals(RecordLayer.HANDSHAKE, datagram[0] & 0xFF);
        assertEquals(HandshakeMessage.SERVER_HELLO, datagram[13] & 0xFF);
        var reader = new TlsReader(datagram, 25, datagram.length - 25);
        reader.skip(2);
        var random = reader.bytes(32);
        assertEquals(cookieExchange, Arrays.equals(random, Handshake.HELLO_RETRY_REQUEST_RANDOM),
                "expected a " + (cookieExchange ? "HelloRetryRequest" : "ServerHello"));
        var echo = reader.vector8();
        assertEquals("", HexFormat.of().formatHex(echo),
                "the server echoed the client's legacy_session_id, which RFC 9147 section 5 forbids");
    }

    /// {@return a ClientHello body with its `legacy_session_id` replaced}
    private static byte[] withSessionId(byte[] body, byte[] sessionId) throws DtlsException {
        var reader = new TlsReader(body);
        var head = reader.bytes(2 + 32);
        reader.vector8();
        var rest = reader.bytes(reader.remaining());
        return new TlsWriter(body.length + sessionId.length).bytes(head).vector8(sessionId).bytes(rest).toByteArray();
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

    /// {@return the ClientHello a DTLS 1.3 client of this library sends first}
    private static HandshakeMessage clientHello() throws Exception {
        var wire = new Wire();
        var connection = new DtlsConnection(wire, DtlsConfig.of(CLIENT).withVersions(Set.of(DtlsVersion.DTLS_1_3)));
        new ClientHandshake(connection, DtlsCertificateVerifier.fingerprints(SERVER.fingerprints()), true).start();
        var datagram = wire.sent.getFirst();
        var body = Arrays.copyOfRange(datagram, 25, datagram.length);
        return new HandshakeMessage(HandshakeMessage.CLIENT_HELLO, 0, body);
    }
}
