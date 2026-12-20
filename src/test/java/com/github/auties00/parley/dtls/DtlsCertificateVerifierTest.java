package com.github.auties00.parley.dtls;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers [DtlsCertificateVerifier] in [DtlsTransport] handshakes over an in-memory link: custom verifiers that
/// accept or reject, the fingerprint verifier, and the held association of [DtlsDeferredVerifier].
@DisplayName("DtlsCertificateVerifier")
@Timeout(60)
class DtlsCertificateVerifierTest {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();
    private static final DtlsCertificate SERVER = DtlsCertificate.generateEcdsa();
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    /// The ends of a handshake whose server side runs on a thread of its own with a verifier of the test's choice.
    record Run(DtlsTransport client, DtlsTransport server, MemoryLink link,
               CompletableFuture<DtlsSrtpKeys> serverResult) implements AutoCloseable {
        static Run start(DtlsCertificateVerifier serverVerifier) {
            return start(serverVerifier, EnumSet.allOf(DtlsVersion.class));
        }

        static Run start(DtlsCertificateVerifier serverVerifier, Set<DtlsVersion> versions) {
            var link = new MemoryLink();
            var client = DtlsTransport.over(link.left, DtlsConfig.of(CLIENT).withVersions(versions));
            var server = DtlsTransport.over(link.right, DtlsConfig.of(SERVER).withVersions(versions));
            var result = new CompletableFuture<DtlsSrtpKeys>();
            Thread.ofVirtual().start(() -> {
                try {
                    result.complete(server.handshake(DtlsRole.SERVER, serverVerifier, TIMEOUT));
                } catch (Throwable throwable) {
                    result.completeExceptionally(throwable);
                }
            });
            return new Run(client, server, link, result);
        }

        DtlsSrtpKeys connectClient() throws Exception {
            return client.handshake(DtlsRole.CLIENT, SERVER.fingerprints(), TIMEOUT);
        }

        /// Runs the client's handshake for a server that rejects it: a DTLS 1.3 client completes once it sent its
        /// `Finished`, before the server's verdict reaches it, so whether it throws depends on timing.
        void connectRejectedClient() throws Exception {
            try {
                connectClient();
            } catch (DtlsException expected) {
                // the server's alert arrived before the client completed
            }
        }

        @Override
        public void close() {
            client.close();
            server.close();
            link.close();
        }
    }

    /// {@return the cause of the server's failure, waiting for it}
    static DtlsException serverFailure(Run run) {
        var failure = assertThrows(Exception.class, () -> run.serverResult().get(20, TimeUnit.SECONDS));
        assertTrue(failure.getCause() instanceof DtlsException, () -> "unexpected failure " + failure);
        return (DtlsException) failure.getCause();
    }

    @Nested
    @DisplayName("synchronous verifiers")
    class Synchronous {
        @Test
        @DisplayName("complete the handshake when the verifier accepts the peer's chain")
        void accepted() throws Exception {
            var seen = new AtomicReference<List<X509Certificate>>();
            try (var run = Run.start(chain -> seen.set(chain))) {
                var clientKeys = run.connectClient();
                var serverKeys = run.serverResult().get(20, TimeUnit.SECONDS);
                assertArrayEquals(clientKeys.localKey(), serverKeys.remoteKey());
                assertEquals(CLIENT.certificate(), seen.get().getFirst());
                assertEquals(CLIENT.certificate(), run.server().remoteCertificate().orElseThrow());
            }
        }

        @Test
        @DisplayName("fail with bad_certificate when the verifier rejects without naming an alert")
        void rejected() throws Exception {
            try (var run = Run.start(_ -> {
                throw new DtlsException("not the expected peer");
            })) {
                run.connectRejectedClient();
                var failure = serverFailure(run);
                assertEquals(DtlsAlert.BAD_CERTIFICATE, failure.alert().orElseThrow());
                assertEquals(DtlsState.FAILED, run.server().state());
            }
        }

        @Test
        @DisplayName("keep the alert a rejecting verifier names")
        void namedAlert() throws Exception {
            try (var run = Run.start(_ -> {
                throw new DtlsException(DtlsAlert.CERTIFICATE_UNKNOWN, "denied");
            })) {
                run.connectRejectedClient();
                assertEquals(DtlsAlert.CERTIFICATE_UNKNOWN, serverFailure(run).alert().orElseThrow());
            }
        }

        @Test
        @DisplayName("match the signalled fingerprints through fingerprints(list), and refuse an empty list")
        void fingerprints() throws Exception {
            assertThrows(IllegalArgumentException.class, () -> DtlsCertificateVerifier.fingerprints(List.of()));
            try (var run = Run.start(DtlsCertificateVerifier.fingerprints(SERVER.fingerprints()))) {
                run.connectRejectedClient();
                assertEquals(DtlsAlert.BAD_CERTIFICATE, serverFailure(run).alert().orElseThrow());
            }
            try (var run = Run.start(DtlsCertificateVerifier.fingerprints(CLIENT.fingerprints()))) {
                run.connectClient();
                assertNotNull(run.serverResult().get(20, TimeUnit.SECONDS));
            }
        }
    }

    @Nested
    @DisplayName("deferred verification")
    class Deferred {
        @ParameterizedTest(name = "{0}")
        @EnumSource(DtlsVersion.class)
        @DisplayName("holds the association until confirmed, then delivers the held data and returns the keys")
        void confirmed(DtlsVersion version) throws Exception {
            var verifier = DtlsCertificateVerifier.deferred(TIMEOUT);
            assertThrows(IllegalStateException.class, verifier::confirm);
            try (var run = Run.start(verifier, EnumSet.of(version))) {
                var received = new LinkedBlockingQueue<byte[]>();
                run.server().applicationData().setReceiver((packet, _) -> {
                    var bytes = new byte[packet.remaining()];
                    packet.get(bytes);
                    received.add(bytes);
                });
                var clientKeys = run.connectClient();
                var chain = verifier.awaitCertificates(Duration.ofSeconds(10)).orElseThrow();
                assertEquals(CLIENT.certificate(), chain.getFirst());
                // held: the server sends nothing, exposes no keys, stays connecting, and holds what arrives
                assertEquals(DtlsState.CONNECTING, run.server().state());
                assertTrue(run.server().srtpKeys().isEmpty());
                assertTrue(run.server().remoteCertificate().isEmpty());
                assertThrows(ClosedChannelException.class,
                        () -> run.server().applicationData().send(ByteBuffer.wrap(new byte[]{1})));
                run.client().applicationData().send(ByteBuffer.wrap(new byte[]{42}));
                assertEquals(null, received.poll(200, TimeUnit.MILLISECONDS));
                assertFalse(run.serverResult().isDone());
                assertTrue(verifier.confirm());
                assertFalse(verifier.confirm());
                assertArrayEquals(new byte[]{42}, received.poll(5, TimeUnit.SECONDS));
                var serverKeys = run.serverResult().get(20, TimeUnit.SECONDS);
                assertArrayEquals(clientKeys.localKey(), serverKeys.remoteKey());
                assertEquals(DtlsState.CONNECTED, run.server().state());
                assertTrue(run.server().srtpKeys().isPresent());
                assertEquals(CLIENT.certificate(), run.server().remoteCertificate().orElseThrow());
                run.server().applicationData().send(ByteBuffer.wrap(new byte[]{7}));
            }
        }

        @Test
        @DisplayName("ends the association with bad_certificate once rejected")
        void rejected() throws Exception {
            var verifier = DtlsCertificateVerifier.deferred(TIMEOUT);
            try (var run = Run.start(verifier)) {
                run.connectClient();
                verifier.awaitCertificates(Duration.ofSeconds(10)).orElseThrow();
                assertTrue(verifier.reject("the proof does not match"));
                assertFalse(verifier.confirm());
                var failure = serverFailure(run);
                assertEquals(DtlsAlert.BAD_CERTIFICATE, failure.alert().orElseThrow());
                assertEquals(DtlsState.FAILED, run.server().state());
                assertTrue(run.server().srtpKeys().isEmpty());
            }
        }

        @Test
        @DisplayName("rejects the peer once its timeout passes without a decision")
        void timedOut() throws Exception {
            var verifier = DtlsCertificateVerifier.deferred(Duration.ofMillis(300));
            try (var run = Run.start(verifier)) {
                run.connectClient();
                var failure = serverFailure(run);
                assertEquals(DtlsAlert.BAD_CERTIFICATE, failure.alert().orElseThrow());
                assertFalse(verifier.confirm());
            }
        }

        @Test
        @DisplayName("ends the handshake as it completes when rejected before")
        void rejectedEarly() throws Exception {
            var verifier = DtlsCertificateVerifier.deferred(TIMEOUT);
            assertTrue(verifier.reject("revoked before the handshake"));
            try (var run = Run.start(verifier)) {
                run.connectRejectedClient();
                assertEquals(DtlsAlert.BAD_CERTIFICATE, serverFailure(run).alert().orElseThrow());
                assertTrue(verifier.awaitCertificates(Duration.ofMillis(100)).isEmpty());
            }
        }

        @Test
        @DisplayName("serves one handshake only")
        void singleUse() throws Exception {
            var verifier = DtlsCertificateVerifier.deferred(TIMEOUT);
            try (var run = Run.start(verifier)) {
                run.connectClient();
                verifier.awaitCertificates(Duration.ofSeconds(10)).orElseThrow();
                verifier.confirm();
                run.serverResult().get(20, TimeUnit.SECONDS);
                var link = new MemoryLink();
                try (var other = DtlsTransport.over(link.right, DtlsConfig.of(SERVER))) {
                    assertThrows(IllegalStateException.class,
                            () -> other.handshake(DtlsRole.SERVER, verifier, Duration.ofSeconds(1)));
                } finally {
                    link.close();
                }
            }
            assertThrows(IllegalArgumentException.class, () -> DtlsCertificateVerifier.deferred(Duration.ZERO));
        }
    }
}
