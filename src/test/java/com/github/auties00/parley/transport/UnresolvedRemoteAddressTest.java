package com.github.auties00.parley.transport;

import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.concurrent.LinkedBlockingQueue;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// A UDP-mode establishment toward an unresolved address (a `c=` host name that did not resolve) is rejected with an
/// [IllegalArgumentException] before it claims the transport, which a later call with a resolved address can then
/// establish.
@DisplayName("MediaTransport UDP-mode establishment toward an unresolved address")
@Timeout(60)
class UnresolvedRemoteAddressTest {
    private static final InetSocketAddress LOOPBACK = new InetSocketAddress(InetAddress.getLoopbackAddress(), 0);
    private static final InetSocketAddress UNRESOLVED = InetSocketAddress.createUnresolved("media.invalid", 5004);
    private static final InetSocketAddress RESOLVED = new InetSocketAddress(InetAddress.getLoopbackAddress(), 9);

    private static MediaTransport.Builder builder() {
        return MediaTransport.builder().eventListener(new LinkedBlockingQueue<MediaTransportEvent>()::add);
    }

    @Test
    @DisplayName("establishDtlsSrtp rejects the address and leaves the transport unclaimed")
    void dtlsSrtp() throws Exception {
        try (var transport = builder().buildUdp(LOOPBACK)) {
            var fingerprints = DtlsCertificate.generateEcdsa().fingerprints();
            assertThrows(IllegalArgumentException.class, () -> transport.establishDtlsSrtp(UNRESOLVED,
                    DtlsRole.CLIENT, fingerprints, Duration.ofSeconds(3)));
            assertDoesNotThrow(() -> transport.establishPlain(RESOLVED),
                    "the rejected call left the transport closed or claimed");
        }
    }

    @Test
    @DisplayName("establishSdes rejects the address and leaves the transport unclaimed")
    void sdes() throws Exception {
        try (var transport = builder().buildUdp(LOOPBACK)) {
            var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
            var keys = SrtpTransportTest.Keys.of(suite, 2);
            assertThrows(IllegalArgumentException.class,
                    () -> transport.establishSdes(UNRESOLVED, keys.first(suite), keys.second(suite)));
            assertDoesNotThrow(() -> transport.establishSdes(RESOLVED, keys.first(suite), keys.second(suite)),
                    "the rejected call left the transport closed or claimed");
        }
    }

    @Test
    @DisplayName("establishPlain rejects the address and leaves the transport unclaimed")
    void plain() throws Exception {
        try (var transport = builder().buildUdp(LOOPBACK)) {
            assertThrows(IllegalArgumentException.class, () -> transport.establishPlain(UNRESOLVED));
            assertDoesNotThrow(() -> transport.establishPlain(RESOLVED),
                    "the rejected call left the transport closed or claimed");
        }
    }
}
