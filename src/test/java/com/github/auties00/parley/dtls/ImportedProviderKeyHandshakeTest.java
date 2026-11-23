package com.github.auties00.parley.dtls;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.security.KeyFactory;
import java.security.Security;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/// A certificate imported with [DtlsCertificate#of(java.security.PrivateKey, java.security.cert.X509Certificate)]
/// whose EC private key comes from another registered JCA provider (BouncyCastle names EC keys `ECDSA`) handshakes
/// in both versions and both roles, because the signing key is classified by its key interface, not its name.
@DisplayName("A DtlsCertificate imported with a provider EC key whose algorithm is ECDSA")
class ImportedProviderKeyHandshakeTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(5);

    static Stream<Arguments> cases() {
        var list = new ArrayList<Arguments>();
        for (var version : DtlsVersion.values()) {
            list.add(Arguments.of(version, DtlsRole.SERVER));
            list.add(Arguments.of(version, DtlsRole.CLIENT));
        }
        return list.stream();
    }

    @ParameterizedTest(name = "{0}, imported key on the {1}")
    @MethodSource("cases")
    @DisplayName("completes the handshake like the same key from the JDK provider")
    void handshake(DtlsVersion version, DtlsRole importedSide) throws Exception {
        // an application that loads PEM keys registers the provider; added last, the JDK providers stay preferred
        var registered = Security.addProvider(new BouncyCastleProvider()) != -1;
        try {
            run(version, importedSide);
        } finally {
            if (registered) {
                Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME);
            }
        }
    }

    private static void run(DtlsVersion version, DtlsRole importedSide) throws Exception {
        var generated = DtlsCertificate.generateEcdsa();
        var providerKey = KeyFactory.getInstance("ECDSA", new BouncyCastleProvider())
                .generatePrivate(new PKCS8EncodedKeySpec(generated.privateKey().getEncoded()));
        assertEquals("ECDSA", providerKey.getAlgorithm());
        // accepted: of() signs and verifies a challenge with the key
        var imported = DtlsCertificate.of(providerKey, generated.certificate());
        var plain = DtlsCertificate.generateEcdsa();
        var clientCertificate = importedSide == DtlsRole.CLIENT ? imported : plain;
        var serverCertificate = importedSide == DtlsRole.SERVER ? imported : plain;
        try (var link = new MemoryLink()) {
            var client = DtlsTransport.over(link.left, DtlsConfig.of(clientCertificate).withVersions(Set.of(version)));
            var server = DtlsTransport.over(link.right, DtlsConfig.of(serverCertificate).withVersions(Set.of(version)));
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
            var failed = importedSide == DtlsRole.CLIENT ? client : server;
            var thrown = importedSide == DtlsRole.CLIENT ? clientError : serverError.get();
            try {
                assertNull(thrown, () -> "the side with the imported key threw " + thrown + " and was left "
                        + failed.state() + " with failure " + failed.failure());
                assertEquals(DtlsState.CONNECTED, client.state());
                assertEquals(DtlsState.CONNECTED, server.state());
            } finally {
                client.close();
                server.close();
            }
        }
    }
}
