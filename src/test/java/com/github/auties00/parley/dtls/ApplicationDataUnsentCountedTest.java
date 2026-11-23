package com.github.auties00.parley.dtls;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// Checks that [DtlsTransportStatistics#packetsSent()] and [DtlsTransportStatistics#bytesSent()] count only the
/// application data datagrams the lower transport sent, as they do for handshake, ACK and alert datagrams.
@DisplayName("DTLS application data the lower transport fails to send")
class ApplicationDataUnsentCountedTest {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();

    private static final DtlsCertificate SERVER = DtlsCertificate.generateEcdsa();

    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    @ParameterizedTest
    @EnumSource(DtlsVersion.class)
    @DisplayName("is not counted as sent")
    void notCounted(DtlsVersion version) throws Exception {
        try (var link = new MemoryLink()) {
            var failing = new FailingSend(link.left);
            var client = DtlsTransport.over(failing, DtlsConfig.of(CLIENT).withVersions(Set.of(version)));
            var server = DtlsTransport.over(link.right, DtlsConfig.of(SERVER).withVersions(Set.of(version)));
            var serverError = new AtomicReference<Throwable>();
            var serverThread = Thread.ofVirtual().start(() -> {
                try {
                    server.handshake(DtlsRole.SERVER, CLIENT.fingerprints(), TIMEOUT);
                } catch (Throwable throwable) {
                    serverError.set(throwable);
                }
            });
            client.handshake(DtlsRole.CLIENT, SERVER.fingerprints(), TIMEOUT);
            serverThread.join(TIMEOUT.toMillis());
            assertEquals(null, serverError.get());
            // let the DTLS 1.3 server's ACK of the client's Finished settle, so nothing else is sent meanwhile
            Thread.sleep(500);
            // failing first, so a retransmission the timer sends meanwhile is not counted either
            failing.failing = true;
            var before = client.statistics();
            assertThrows(IOException.class, () -> client.applicationData().send(ByteBuffer.wrap(new byte[100])));
            var after = client.statistics();
            try {
                assertEquals(before.packetsSent(), after.packetsSent(),
                        "packetsSent counted an application data datagram the lower transport did not send");
                assertEquals(before.bytesSent(), after.bytesSent(),
                        "bytesSent counted an application data datagram the lower transport did not send");
            } finally {
                client.close();
                server.close();
            }
        }
    }

    /// A lower transport that forwards to `delegate` until [#failing] is set, then fails every send.
    private static final class FailingSend implements DatagramTransport {
        private final DatagramTransport delegate;

        private volatile boolean failing;

        private FailingSend(DatagramTransport delegate) {
            this.delegate = delegate;
        }

        @Override
        public void send(ByteBuffer datagram) throws IOException {
            if (failing) {
                throw new IOException("the path is down");
            }
            delegate.send(datagram);
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
            delegate.setReceiver(receiver);
        }

        @Override
        public int maxDatagramSize() {
            return delegate.maxDatagramSize();
        }

        @Override
        public void close() {
        }
    }
}
