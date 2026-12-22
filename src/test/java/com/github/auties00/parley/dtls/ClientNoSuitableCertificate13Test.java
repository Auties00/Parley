package com.github.auties00.parley.dtls;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A DTLS 1.3 client whose certificates fit none of the signature schemes of the server's CertificateRequest MUST
/// answer with a Certificate message containing no certificates (RFC 8446 section 4.4.2), leaving the decision to the
/// server, as the DTLS 1.2 client of this library already does; it must not abort the handshake itself.
///
/// The server here asks for `rsa_pss_rsae_sha256` only, while the client holds an ECDSA certificate. The rest of the
/// server's flight is re-signed and re-finished over the rewritten request, as a genuine server would send it.
@DisplayName("A DTLS 1.3 client with no certificate fitting the CertificateRequest")
class ClientNoSuitableCertificate13Test {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();

    private static final DtlsCertificate SERVER = DtlsCertificate.generateEcdsa();

    @Test
    @DisplayName("answers with an empty Certificate (RFC 8446 section 4.4.2)")
    void sendsEmptyCertificate() throws Exception {
        var driver = new HandshakeDriver(CLIENT, SERVER, Set.of(DtlsVersion.DTLS_1_3));
        var client = driver.client;
        for (var item : HandshakeDriver.flight(driver.serverConnection)) {
            var message = item.message();
            var seq = message.messageSeq();
            switch (message.type()) {
                case HandshakeMessage.CERTIFICATE_REQUEST -> {
                    // empty context, signature_algorithms = rsa_pss_rsae_sha256 only
                    var body = new TlsWriter(32).vector8(new byte[0]);
                    var extensions = body.open16();
                    body.u16(Handshake.EXT_SIGNATURE_ALGORITHMS).u16(4).u16(2).u16(0x0804);
                    body.close(extensions);
                    client.onMessage(new HandshakeMessage(message.type(), seq, body.toByteArray()), item.epoch());
                }
                case HandshakeMessage.CERTIFICATE_VERIFY -> {
                    var scheme = DtlsSignatureScheme.ECDSA_SECP256R1_SHA256;
                    var signature = scheme.sign(SERVER.privateKey(), client.certificateVerifyContent13(true));
                    var body = new TlsWriter(128).u16(scheme.id()).vector16(signature).toByteArray();
                    client.onMessage(new HandshakeMessage(message.type(), seq, body), item.epoch());
                }
                case HandshakeMessage.FINISHED -> {
                    var body = client.finished13(client.serverHandshakeSecret);
                    assertDoesNotThrow(() -> client.onMessage(new HandshakeMessage(message.type(), seq, body), item.epoch()),
                            "the client aborted instead of sending an empty Certificate");
                }
                default -> client.onMessage(message, item.epoch());
            }
        }
        assertTrue(client.complete, "the client did not finish its handshake");
        var answer = HandshakeDriver.flight(driver.clientConnection);
        var certificate = answer.stream().filter(item -> item.message().type() == HandshakeMessage.CERTIFICATE)
                .findFirst().orElseThrow(() -> new AssertionError("the client sent no Certificate"));
        // certificate_request_context <0>, certificate_list <0>
        assertArrayEquals(new byte[]{0, 0, 0, 0}, certificate.message().body());
        assertFalse(answer.stream().anyMatch(item -> item.message().type() == HandshakeMessage.CERTIFICATE_VERIFY),
                "a CertificateVerify follows an empty Certificate");
    }
}
