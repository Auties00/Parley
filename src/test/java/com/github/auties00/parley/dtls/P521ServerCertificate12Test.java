package com.github.auties00.parley.dtls;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/// A DTLS 1.2 server presents an ECDSA certificate only on a curve the client lists in `supported_groups` (RFC 8422
/// section 5.1), so the client of this library must list secp521r1 (25) for a server with a P-521 certificate, which
/// [DtlsCertificate#of(java.security.PrivateKey, java.security.cert.X509Certificate)] accepts, to connect at all.
@DisplayName("A DTLS 1.2 server of this library with a P-521 certificate")
class P521ServerCertificate12Test {
    private static final Duration TIMEOUT = Duration.ofSeconds(5);

    @Test
    @DisplayName("completes a handshake with a DTLS 1.2 client of this library")
    void handshake() throws Exception {
        var serverCertificate = p521Certificate();
        var clientCertificate = DtlsCertificate.generateEcdsa();
        try (var link = new MemoryLink()) {
            var client = DtlsTransport.over(link.left,
                    DtlsConfig.of(clientCertificate).withVersions(Set.of(DtlsVersion.DTLS_1_2)));
            var server = DtlsTransport.over(link.right,
                    DtlsConfig.of(serverCertificate).withVersions(Set.of(DtlsVersion.DTLS_1_2)));
            var serverError = new AtomicReference<Throwable>();
            var serverThread = Thread.ofVirtual().start(() -> {
                try {
                    server.handshake(DtlsRole.SERVER, clientCertificate.fingerprints(), TIMEOUT);
                } catch (Throwable throwable) {
                    serverError.set(throwable);
                }
            });
            Throwable clientError = null;
            try {
                client.handshake(DtlsRole.CLIENT, serverCertificate.fingerprints(), TIMEOUT);
            } catch (Throwable throwable) {
                clientError = throwable;
            }
            serverThread.join(TIMEOUT.toMillis() * 2);
            try {
                var serverFailure = serverError.get();
                assertNull(serverFailure, () -> "the server failed: " + serverFailure);
                assertNull(clientError, "the client failed");
                assertEquals(DtlsState.CONNECTED, client.state());
                assertEquals(DtlsState.CONNECTED, server.state());
            } finally {
                client.close();
                server.close();
            }
        }
    }

    /// {@return a self-signed certificate on a fresh P-521 key, built like the generated P-256 ones}
    private static DtlsCertificate p521Certificate() throws Exception {
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp521r1"));
        var keyPair = generator.generateKeyPair();
        var identifier = DtlsCertificate.class.getDeclaredField("ECDSA_SHA256");
        identifier.setAccessible(true);
        var selfSigned = DtlsCertificate.class.getDeclaredMethod("selfSigned", KeyPair.class, String.class,
                byte[].class, ZonedDateTime.class, ZonedDateTime.class);
        selfSigned.setAccessible(true);
        var now = ZonedDateTime.now(ZoneOffset.UTC);
        var generated = (DtlsCertificate) selfSigned.invoke(null, keyPair, "SHA256withECDSA", identifier.get(null), now,
                now.plusDays(1));
        // imported as an application would, which checks the curve
        return DtlsCertificate.of(generated.privateKey(), generated.certificate());
    }
}
