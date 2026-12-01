package com.github.auties00.parley.peer;

import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.stats.CertificateStats;
import com.github.auties00.parley.stats.RtcStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the certificate statistics of a peer's chain: webrtc-stats has one `certificate` object per certificate, each
/// naming the one after it as its `issuerCertificateId`, and the transport's `remoteCertificateId` naming the leaf.
@DisplayName("remote certificate chain statistics")
class RemoteCertificateStatsTest {
    private static final DtlsCertificate LEAF = DtlsCertificate.generateEcdsa();
    private static final DtlsCertificate INTERMEDIATE = DtlsCertificate.generateEcdsa();
    private static final DtlsCertificate ROOT = DtlsCertificate.generateRsa();

    @Test
    @DisplayName("links every certificate of the chain to the next one, the leaf first")
    void chain() {
        var result = new ArrayList<RtcStats>();
        var leaf = StatsMapper.remoteChainStats(Instant.EPOCH,
                List.of(LEAF.certificate(), INTERMEDIATE.certificate(), ROOT.certificate()), new HashSet<>(), result);
        var certificates = result.stream().map(CertificateStats.class::cast).toList();
        assertEquals(3, certificates.size());
        var byId = new java.util.HashMap<String, CertificateStats>();
        certificates.forEach(stats -> byId.put(stats.id(), stats));
        var first = byId.get(leaf.orElseThrow());
        assertEquals(java.util.Base64.getEncoder().encodeToString(LEAF.encoded()), first.base64Certificate());
        var second = byId.get(first.issuerCertificateId().orElseThrow());
        var third = byId.get(second.issuerCertificateId().orElseThrow());
        assertEquals(Optional.empty(), third.issuerCertificateId());
        assertEquals(java.util.Base64.getEncoder().encodeToString(ROOT.encoded()), third.base64Certificate());
    }

    @Test
    @DisplayName("names no certificate for an empty chain and reports a certificate already reported once")
    void emptyAndShared() {
        var result = new ArrayList<RtcStats>();
        var reported = new HashSet<String>();
        assertEquals(Optional.empty(), StatsMapper.remoteChainStats(Instant.EPOCH, List.of(), reported, result));
        assertTrue(result.isEmpty());
        var once = StatsMapper.remoteChainStats(Instant.EPOCH, List.of(LEAF.certificate()), reported, result);
        var twice = StatsMapper.remoteChainStats(Instant.EPOCH, List.of(LEAF.certificate()), reported, result);
        assertEquals(once, twice);
        assertEquals(1, result.size());
    }
}
