package com.github.auties00.parley.dtls;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Pins what [DtlsTransport#handshake(DtlsRole,java.util.List,Duration)] documents for an unprotected message the
/// handshake refuses (in DTLS 1.2, the peer's certificate included): it sends no alert while the genuine message may
/// still arrive, and the refusal becomes the failure, with its fatal alert sent to the peer, when the timeout elapses.
@DisplayName("A handshake that times out on a refused unprotected message")
class RefusedHelloAlertAtTimeoutTest {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();

    private static final DtlsCertificate SERVER = DtlsCertificate.generateEcdsa();

    @Test
    @DisplayName("sends its alert only when the timeout elapses")
    void alertAtTimeout() throws Exception {
        var link = new MemoryLink();
        var config = Set.of(DtlsVersion.DTLS_1_2);
        var client = DtlsTransport.over(link.left, DtlsConfig.of(CLIENT).withVersions(config));
        var server = DtlsTransport.over(link.right, DtlsConfig.of(SERVER).withVersions(config));
        var timeout = Duration.ofMillis(1500);
        var serverThread = Thread.ofVirtual().start(() -> {
            try {
                server.handshake(DtlsRole.SERVER, CLIENT.fingerprints(), Duration.ofSeconds(3));
            } catch (Exception ignored) {
                // the client aborts
            }
        });
        var start = System.nanoTime();
        var failure = assertThrows(DtlsException.class, () -> client.handshake(DtlsRole.CLIENT,
                DtlsCertificate.generateEcdsa().fingerprints(), timeout));
        var elapsed = System.nanoTime() - start;
        assertEquals(DtlsAlert.BAD_CERTIFICATE, failure.alert().orElseThrow(), failure.getMessage());
        serverThread.join(5000);
        var alerts = 0;
        synchronized (link.left.sent) {
            for (var datagram : link.left.sent) {
                if ((datagram[0] & 0xFF) == RecordLayer.ALERT) {
                    alerts++;
                    // an epoch 0 alert record is plaintext: level at offset 13, description at offset 14
                    assertEquals(2, datagram[13], "the alert is fatal");
                    assertEquals(42, datagram[14] & 0xFF, "the alert is bad_certificate");
                }
            }
        }
        client.close();
        server.close();
        link.close();
        assertTrue(elapsed >= timeout.toNanos(), "the client failed before its timeout");
        assertEquals(1, alerts, "the client sends one alert, when its handshake times out");
    }
}
