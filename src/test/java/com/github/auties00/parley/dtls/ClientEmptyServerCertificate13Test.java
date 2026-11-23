package com.github.auties00.parley.dtls;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// A DTLS 1.3 server that presents an empty `Certificate` message must be refused by the client with `decode_error`
/// (RFC 8446 section 4.4.2.4); `certificate_required` is the alert a server sends when a client presents none.
@DisplayName("An empty Certificate from a DTLS 1.3 server")
class ClientEmptyServerCertificate13Test {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();

    private static final DtlsCertificate SERVER = DtlsCertificate.generateEcdsa();

    @Test
    @DisplayName("is refused by the client with decode_error (RFC 8446 section 4.4.2.4)")
    void refused() throws Exception {
        var driver = new HandshakeDriver(CLIENT, SERVER, Set.of(DtlsVersion.DTLS_1_3));
        DtlsException failure = null;
        for (var item : HandshakeDriver.flight(driver.serverConnection)) {
            var message = item.message();
            if (message.type() == HandshakeMessage.CERTIFICATE) {
                // certificate_request_context <0> and an empty certificate_list
                var empty = new HandshakeMessage(HandshakeMessage.CERTIFICATE, message.messageSeq(), new byte[]{0, 0, 0, 0});
                failure = assertThrows(DtlsException.class, () -> driver.client.onMessage(empty, item.epoch()));
                break;
            }
            driver.client.onMessage(message, item.epoch());
        }
        assertNotNull(failure, "the server sent no Certificate");
        assertEquals(Optional.of(DtlsAlert.DECODE_ERROR), failure.alert(), failure.getMessage());
    }
}
