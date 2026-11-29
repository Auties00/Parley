package com.github.auties00.parley.transport;

import com.github.auties00.parley.dtls.DtlsFingerprint;
import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.ice.IceCandidate;
import com.github.auties00.parley.ice.IceParameters;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The class doc of [MediaTransport] promises that an establishing method checks its arguments before it claims the
/// transport, so a call it rejects with a [NullPointerException] leaves the transport as it was. A list argument that
/// holds a `null` element is such a rejected argument.
@DisplayName("MediaTransport establishment with a null list element")
class EstablishNullElementTest {
    private static final InetSocketAddress LOOPBACK = new InetSocketAddress(InetAddress.getLoopbackAddress(), 0);

    @Test
    @DisplayName("a null fingerprint in UDP mode is rejected and leaves the transport usable")
    void nullFingerprintUdp() throws Exception {
        try (var transport = MediaTransport.builder().networkStack(new LoopbackNetworkStack())
                .eventListener(new LinkedBlockingQueue<MediaTransportEvent>()::add).buildUdp(LOOPBACK)) {
            var nowhere = new InetSocketAddress(InetAddress.getLoopbackAddress(), 9);
            var fingerprints = Arrays.asList(transport.fingerprints().getFirst(), (DtlsFingerprint) null);
            assertThrows(NullPointerException.class, () -> transport.establishDtlsSrtp(nowhere, DtlsRole.CLIENT,
                    fingerprints, Duration.ofSeconds(2)));
            var suite = SrtpCryptoSuite.AEAD_AES_128_GCM;
            var keys = SrtpTransportTest.Keys.of(suite, 1);
            assertDoesNotThrow(() -> transport.establishSdes(nowhere, keys.first(suite), keys.second(suite)),
                    "the rejected call left the transport closed or claimed");
            assertTrue(transport.rtp().isPresent());
        }
    }

    @Test
    @DisplayName("a null candidate in ICE mode is rejected and leaves the transport usable")
    void nullCandidateIce() throws Exception {
        try (var transport = MediaTransport.builder().eventListener(new LinkedBlockingQueue<MediaTransportEvent>()::add)
                .build()) {
            var remote = new IceParameters("remoteufrag", "remotepassword0123456789", false);
            List<IceCandidate> candidates = Arrays.asList((IceCandidate) null);
            assertThrows(NullPointerException.class, () -> transport.establishPlain(remote, candidates,
                    Duration.ofSeconds(2)));
            var again = assertThrows(Exception.class, () -> transport.establishPlain(remote, List.of(),
                    Duration.ofMillis(300)));
            assertFalse(again instanceof IllegalStateException,
                    "the rejected call left the transport closed or claimed: " + again);
        }
    }
}
