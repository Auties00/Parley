package com.github.auties00.parley.dtls;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// A DTLS 1.3 CertificateEntry that carries an extension the receiver never requested (here `status_request`, 5)
/// must make the receiver abort with `unsupported_extension` (RFC 8446 section 4.2; section 4.4.2: extensions in the
/// Certificate message must correspond to ones the peer sent), in either role.
@DisplayName("A DTLS 1.3 CertificateEntry with an unsolicited extension")
class UnsolicitedCertificateEntryExtensionTest {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();

    private static final DtlsCertificate SERVER = DtlsCertificate.generateEcdsa();

    @Test
    @DisplayName("is refused by the client with unsupported_extension")
    void refusedByClient() throws Exception {
        var driver = new HandshakeDriver(CLIENT, SERVER, Set.of(DtlsVersion.DTLS_1_3));
        DtlsException failure = null;
        for (var item : HandshakeDriver.flight(driver.serverConnection)) {
            var message = item.message();
            if (message.type() == HandshakeMessage.CERTIFICATE) {
                var rewritten = withEntryExtension(message, SERVER);
                failure = assertThrows(DtlsException.class, () -> driver.client.onMessage(rewritten, item.epoch()),
                        "the client accepted a Certificate whose entry carries status_request, which it never sent");
                break;
            }
            driver.client.onMessage(message, item.epoch());
        }
        assertNotNull(failure, "the server sent no Certificate");
        assertEquals(Optional.of(DtlsAlert.UNSUPPORTED_EXTENSION), failure.alert(), failure.getMessage());
    }

    @Test
    @DisplayName("is refused by the server with unsupported_extension")
    void refusedByServer() throws Exception {
        var driver = new HandshakeDriver(CLIENT, SERVER, Set.of(DtlsVersion.DTLS_1_3));
        for (var item : HandshakeDriver.flight(driver.serverConnection)) {
            driver.client.onMessage(item.message(), item.epoch());
        }
        DtlsException failure = null;
        for (var item : HandshakeDriver.flight(driver.clientConnection)) {
            var message = item.message();
            if (message.type() == HandshakeMessage.CERTIFICATE) {
                var rewritten = withEntryExtension(message, CLIENT);
                failure = assertThrows(DtlsException.class, () -> driver.server.onMessage(rewritten, item.epoch()),
                        "the server accepted a Certificate whose entry carries status_request, which it never sent");
                break;
            }
            driver.server.onMessage(message, item.epoch());
        }
        assertNotNull(failure, "the client sent no Certificate");
        assertEquals(Optional.of(DtlsAlert.UNSUPPORTED_EXTENSION), failure.alert(), failure.getMessage());
    }

    /// {@return the Certificate message of a certificate whose single entry carries an empty status_request}
    private static HandshakeMessage withEntryExtension(HandshakeMessage original, DtlsCertificate certificate) {
        var writer = new TlsWriter(2048).vector8(new byte[0]);
        var list = writer.open24();
        writer.u24(certificate.encoded().length).bytes(certificate.encoded());
        var extensions = writer.open16();
        writer.u16(5).u16(0);
        writer.close(extensions);
        writer.close(list);
        return new HandshakeMessage(HandshakeMessage.CERTIFICATE, original.messageSeq(), writer.toByteArray());
    }
}
