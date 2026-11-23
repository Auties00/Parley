package com.github.auties00.parley.dtls;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// The order a DTLS 1.3 client accepts the server's encrypted flight in, played by a server whose test hook skips or
/// reorders messages while keeping its transcript, and so its `Finished`, consistent with what it sent.
@DisplayName("DTLS 1.3 client message order")
class DtlsMessageOrderTest {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();
    private static final DtlsCertificate SERVER = DtlsCertificate.generateEcdsa();
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    private static final int EE = HandshakeMessage.ENCRYPTED_EXTENSIONS;
    private static final int CR = HandshakeMessage.CERTIFICATE_REQUEST;
    private static final int CERT = HandshakeMessage.CERTIFICATE;
    private static final int CV = HandshakeMessage.CERTIFICATE_VERIFY;
    private static final int FIN = HandshakeMessage.FINISHED;

    @AfterEach
    void resetHook() {
        ServerHandshake.encryptedFlightForTesting = null;
    }

    static Stream<Arguments> outOfOrder() {
        return Stream.of(
                Arguments.of("no EncryptedExtensions", List.of(CR, CERT, CV, FIN)),
                Arguments.of("EncryptedExtensions after Certificate", List.of(CR, CERT, EE, CV, FIN)),
                Arguments.of("CertificateRequest after Certificate", List.of(EE, CERT, CR, CV, FIN)),
                Arguments.of("a repeated CertificateRequest", List.of(EE, CR, CR, CERT, CV, FIN)),
                Arguments.of("a repeated EncryptedExtensions", List.of(EE, EE, CR, CERT, CV, FIN)),
                Arguments.of("CertificateVerify before Certificate", List.of(EE, CR, CV, CERT, FIN)));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("outOfOrder")
    @DisplayName("refuses a server flight out of order with unexpected_message, whether SRTP is required or not")
    void refusesOutOfOrder(String description, List<Integer> order) throws Exception {
        for (var requireSrtp : List.of(true, false)) {
            ServerHandshake.encryptedFlightForTesting = order;
            var exception = assertThrows(DtlsException.class, () -> handshake(requireSrtp),
                    description + ", requireSrtp=" + requireSrtp);
            assertEquals(DtlsAlert.UNEXPECTED_MESSAGE, exception.alert().orElseThrow(),
                    description + ", requireSrtp=" + requireSrtp);
        }
    }

    @Test
    @DisplayName("accepts a flight without the optional CertificateRequest")
    void optionalCertificateRequest() throws Exception {
        ServerHandshake.encryptedFlightForTesting = List.of(EE, CERT, CV, FIN);
        assertNotNull(handshake(true));
    }

    /// Runs a DTLS 1.3 handshake with the server in the background and {@return the client's SRTP keys, `null`
    /// when SRTP was not required}
    private static DtlsSrtpKeys handshake(boolean requireSrtp) throws Exception {
        var versions = Set.of(DtlsVersion.DTLS_1_3);
        try (var link = new MemoryLink()) {
            var client = DtlsTransport.over(link.left, DtlsConfig.of(CLIENT).withVersions(versions));
            var server = DtlsTransport.over(link.right, DtlsConfig.of(SERVER).withVersions(versions));
            var thread = Thread.ofVirtual().start(() -> {
                try {
                    server.handshake(DtlsRole.SERVER, CLIENT.fingerprints(), TIMEOUT);
                } catch (Exception ignored) {
                    // the server fails once the client aborts, or once its own CertificateRequest went unsent
                }
            });
            try {
                if (requireSrtp) {
                    return client.handshake(DtlsRole.CLIENT, SERVER.fingerprints(), TIMEOUT);
                }
                client.handshakeWithoutSrtp(DtlsRole.CLIENT, SERVER.fingerprints(), TIMEOUT);
                return null;
            } finally {
                client.close();
                server.close();
                thread.join(TIMEOUT.toMillis());
            }
        }
    }
}
