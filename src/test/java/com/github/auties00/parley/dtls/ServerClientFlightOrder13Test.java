package com.github.auties00.parley.dtls;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// RFC 8446 section 4: handshake messages must come in the order of section 4.4.1, and a peer that receives one out of
/// order must abort with `unexpected_message`. The client's last DTLS 1.3 flight after a CertificateRequest is
/// Certificate, CertificateVerify (when the Certificate is not empty) and Finished; the server must refuse a second
/// CertificateVerify, and a Finished that arrives where the Certificate or CertificateVerify belongs, with
/// `unexpected_message`.
@DisplayName("The DTLS 1.3 server facing the client's final flight out of order")
class ServerClientFlightOrder13Test {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();

    private static final DtlsCertificate SERVER = DtlsCertificate.generateEcdsa();

    /// {@return a driver whose client has processed the server's whole flight}
    private static HandshakeDriver driver() throws Exception {
        var driver = new HandshakeDriver(CLIENT, SERVER, Set.of(DtlsVersion.DTLS_1_3));
        for (var item : HandshakeDriver.flight(driver.serverConnection)) {
            driver.client.onMessage(item.message(), item.epoch());
        }
        return driver;
    }

    private static HandshakeMessage message(HandshakeDriver driver, int type) throws Exception {
        for (var item : HandshakeDriver.flight(driver.clientConnection)) {
            if (item.message().type() == type) {
                return item.message();
            }
        }
        throw new AssertionError("the client sent no message " + type);
    }

    @Test
    @DisplayName("refuses a second CertificateVerify with unexpected_message")
    void secondCertificateVerify() throws Exception {
        var driver = driver();
        var certificate = message(driver, HandshakeMessage.CERTIFICATE);
        var verify = message(driver, HandshakeMessage.CERTIFICATE_VERIFY);
        driver.server.onMessage(certificate, 2);
        driver.server.onMessage(verify, 2);
        // a second CertificateVerify, validly signed over the transcript that now holds the first one
        var signed = driver.server.certificateVerifyContent13(false);
        var scheme = DtlsSignatureScheme.ECDSA_SECP256R1_SHA256;
        var body = new TlsWriter(128).u16(scheme.id()).vector16(scheme.sign(CLIENT.privateKey(), signed)).toByteArray();
        var second = new HandshakeMessage(HandshakeMessage.CERTIFICATE_VERIFY, verify.messageSeq() + 1, body);
        var failure = assertThrows(DtlsException.class, () -> driver.server.onMessage(second, 2),
                "the server accepted a second CertificateVerify");
        assertEquals(Optional.of(DtlsAlert.UNEXPECTED_MESSAGE), failure.alert(), failure.getMessage());
    }

    @Test
    @DisplayName("refuses a Finished in place of the CertificateVerify with unexpected_message")
    void finishedWithoutCertificateVerify() throws Exception {
        var driver = driver();
        driver.server.onMessage(message(driver, HandshakeMessage.CERTIFICATE), 2);
        var finished = message(driver, HandshakeMessage.FINISHED);
        var failure = assertThrows(DtlsException.class, () -> driver.server.onMessage(finished, 2));
        assertEquals(Optional.of(DtlsAlert.UNEXPECTED_MESSAGE), failure.alert(), failure.getMessage());
    }

    @Test
    @DisplayName("refuses a Finished in place of the Certificate with unexpected_message")
    void finishedWithoutCertificate() throws Exception {
        var driver = driver();
        var finished = message(driver, HandshakeMessage.FINISHED);
        var failure = assertThrows(DtlsException.class, () -> driver.server.onMessage(finished, 2));
        assertEquals(Optional.of(DtlsAlert.UNEXPECTED_MESSAGE), failure.alert(), failure.getMessage());
    }
}
