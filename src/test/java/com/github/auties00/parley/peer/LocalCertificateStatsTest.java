package com.github.auties00.parley.peer;

import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.dtls.DtlsVersion;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.stats.CertificateStats;
import com.github.auties00.parley.stats.TransportStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.MessageDigest;
import java.time.Duration;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers `localCertificateId` with several configured certificates: it names the certificate the DTLS handshake
/// presented, which a DTLS 1.2 server picks by its preference order among those the client's cipher suites allow.
@DisplayName("local certificate of the transport statistics")
class LocalCertificateStatsTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    /// {@return a DTLS 1.2 connection over loopback with `certificates`}
    private static PeerConnection loopback(List<DtlsCertificate> certificates) {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .dtlsVersions(Set.of(DtlsVersion.DTLS_1_2))
                .certificates(certificates)
                .build());
    }

    @Test
    @DisplayName("names the RSA certificate an RSA-first DTLS 1.2 server presents to a client that accepts both")
    void presentedCertificate() throws Exception {
        var rsa = DtlsCertificate.generateRsa();
        var ecdsa = DtlsCertificate.generateEcdsa();
        try (var a = loopback(List.of(rsa, ecdsa)); var b = loopback(List.of(DtlsCertificate.generateEcdsa()))) {
            a.addTransceiver(MediaKind.AUDIO);
            a.setLocalDescription(a.createOffer());
            assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
            b.setRemoteDescription(a.localDescription().orElseThrow());
            b.setLocalDescription(b.createAnswer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            a.setRemoteDescription(b.localDescription().orElseThrow());
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var report = a.getStats();
            var transport = report.all(TransportStats.class).getFirst();
            assertEquals(Optional.of("CF" + fingerprint(rsa)), transport.localCertificateId());
            assertTrue(report.all(CertificateStats.class).stream()
                    .anyMatch(stats -> stats.id().equals(transport.localCertificateId().orElseThrow())));
        }
    }

    /// {@return the uppercase, colon-separated SHA-256 fingerprint of a certificate}
    private static String fingerprint(DtlsCertificate certificate) throws Exception {
        return HexFormat.ofDelimiter(":").withUpperCase().formatHex(
                MessageDigest.getInstance("SHA-256").digest(certificate.certificate().getEncoded()));
    }
}
