package com.github.auties00.parley.dtls;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Checks that a server configured with an RSA certificate first and an ECDSA one second, facing a client that offers
/// both the `ECDHE_RSA` and the `ECDHE_ECDSA` suites, presents the RSA certificate in either version, as the
/// preference order of [DtlsConfig#certificates()] requires.
@DisplayName("A server with several certificates")
class ServerCertificatePreferenceTest {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();

    private static final DtlsCertificate RSA = DtlsCertificate.generateRsa();

    private static final DtlsCertificate ECDSA = DtlsCertificate.generateEcdsa();

    @ParameterizedTest
    @EnumSource(DtlsVersion.class)
    @DisplayName("presents the first configured certificate the client's suites allow")
    void firstCertificate(DtlsVersion version) throws Exception {
        var clientConfig = DtlsConfig.of(CLIENT).withVersions(Set.of(version));
        var serverConfig = DtlsConfig.of(RSA).withCertificates(List.of(RSA, ECDSA)).withVersions(Set.of(version));
        var link = new MemoryLink();
        var client = DtlsTransport.over(link.left, clientConfig);
        var server = DtlsTransport.over(link.right, serverConfig);
        var thread = Thread.ofVirtual().start(() -> {
            try {
                server.handshake(DtlsRole.SERVER, CLIENT.fingerprints(), Duration.ofSeconds(10));
            } catch (Exception ignored) {
                // the client's assertion reports the outcome
            }
        });
        try {
            var fingerprints = new ArrayList<>(RSA.fingerprints());
            fingerprints.addAll(ECDSA.fingerprints());
            client.handshake(DtlsRole.CLIENT, fingerprints, Duration.ofSeconds(10));
            thread.join(10_000);
            assertEquals(RSA.certificate(), server.localCertificate().orElseThrow(),
                    "the server presented its second certificate over its first, RSA");
        } finally {
            client.close();
            server.close();
            link.close();
        }
    }
}
