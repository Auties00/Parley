package com.github.auties00.parley.transport;

import com.github.auties00.parley.dtls.DtlsAlert;
import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.dtls.DtlsConfig;
import com.github.auties00.parley.dtls.DtlsException;
import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.dtls.DtlsState;
import com.github.auties00.parley.dtls.DtlsTransport;
import com.github.auties00.parley.dtls.DtlsVersion;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.time.Duration;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;

/// Checks that [MediaTransportFailure.DtlsFailed] names the fatal alert the established DTLS association failed on.
///
/// The peer here is a plain [DtlsTransport] over a UDP socket of the test's own. After both sides are established the
/// peer's DTLS 1.3 integrity limit is lowered (as the DTLS tests do) and forged records of its current epoch are fed to
/// it, so it ends the association with a fatal `bad_record_mac` alert, which the media transport receives.
@DisplayName("MediaTransport and the alert of a failed DTLS association")
@Timeout(60)
class DtlsFailedAlertTest {
    private static final InetSocketAddress LOOPBACK = new InetSocketAddress(InetAddress.getLoopbackAddress(), 0);

    /// A datagram path over a UDP socket the test owns, so it can stop delivering the transport's datagrams and hand
    /// the peer forged ones.
    private static final class SocketPath implements DatagramTransport {
        final DatagramChannel channel;
        volatile PacketReceiver receiver = (_, _) -> {
        };
        volatile boolean dropIncoming;

        SocketPath(InetSocketAddress remote) throws IOException {
            this.channel = DatagramChannel.open().bind(LOOPBACK).connect(remote);
            Thread.ofPlatform().daemon().start(() -> {
                var buffer = ByteBuffer.allocate(65536);
                while (channel.isOpen()) {
                    try {
                        buffer.clear();
                        channel.receive(buffer);
                    } catch (IOException exception) {
                        return;
                    }
                    buffer.flip();
                    if (!dropIncoming) {
                        receiver.receive(buffer, System.nanoTime());
                    }
                }
            });
        }

        InetSocketAddress localAddress() throws IOException {
            return (InetSocketAddress) channel.getLocalAddress();
        }

        @Override
        public void send(ByteBuffer datagram) throws IOException {
            channel.write(datagram);
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
            this.receiver = receiver;
        }

        @Override
        public int maxDatagramSize() {
            return 1200;
        }

        @Override
        public void close() {
            try {
                channel.close();
            } catch (IOException _) {
                // nothing to release
            }
        }
    }

    /// {@return a DTLS 1.3 record of the epoch with the low bits `bits` whose authentication cannot verify}
    private static byte[] forgedRecord13(int bits, Random random) {
        var body = new byte[48];
        random.nextBytes(body);
        var record = new byte[5 + body.length];
        record[0] = (byte) (0x2C | bits);
        record[4] = (byte) body.length;
        System.arraycopy(body, 0, record, 5, body.length);
        return record;
    }

    @Test
    @DisplayName("reports the peer's fatal alert in the DtlsFailed failure")
    void peerAlertReported() throws Exception {
        var events = new LinkedBlockingQueue<MediaTransportEvent>();
        var versions = Set.of(DtlsVersion.DTLS_1_3);
        var peerCertificate = DtlsCertificate.generateEcdsa();
        try (var transport = MediaTransport.builder().networkStack(new LoopbackNetworkStack()).dtlsVersions(versions)
                .eventListener(events::add).buildUdp(LOOPBACK)) {
            var path = new SocketPath(transport.localAddress().orElseThrow());
            var peer = DtlsTransport.over(path, DtlsConfig.of(peerCertificate).withVersions(versions));
            try {
                var peerFailure = new AtomicReference<Throwable>();
                var peerThread = Thread.ofVirtual().start(() -> {
                    try {
                        peer.handshake(DtlsRole.CLIENT, transport.fingerprints(), Duration.ofSeconds(20));
                    } catch (Throwable throwable) {
                        peerFailure.set(throwable);
                    }
                });
                transport.establishDtlsSrtp(path.localAddress(), DtlsRole.SERVER, peerCertificate.fingerprints(),
                        Duration.ofSeconds(20));
                peerThread.join();
                assertNull(peerFailure.get(), () -> "the peer's handshake failed: " + peerFailure.get());
                MediaTransportTest.next(events, MediaTransportEvent.Established.class);

                // the integrity limit of the peer's current key drops to 4, and the transport's answer to the key
                // update the peer then asks for is lost, so the forged records reach the limit
                var records = peer.getClass().getDeclaredMethod("records");
                records.setAccessible(true);
                var recordLayer = records.invoke(peer);
                var layerClass = recordLayer.getClass();
                var keyUpdate = layerClass.getDeclaredField("KEY_UPDATE_RECORDS");
                keyUpdate.setAccessible(true);
                var maxRecords = layerClass.getDeclaredField("MAX_RECORDS_13");
                maxRecords.setAccessible(true);
                var limits = layerClass.getDeclaredMethod("limitsForTesting", long.class, long.class, long.class);
                limits.setAccessible(true);
                limits.invoke(recordLayer, keyUpdate.getLong(null), maxRecords.getLong(null), 4L);
                path.dropIncoming = true;
                var readEpoch = peer.getClass().getDeclaredField("readEpoch");
                readEpoch.setAccessible(true);
                // seed: the forged records fail authentication whatever their content
                var random = new Random(4);
                for (var forged = 0; forged < 2000 && peer.state() != DtlsState.FAILED; forged++) {
                    var bits = (int) (readEpoch.getLong(peer) & 3);
                    path.receiver.receive(ByteBuffer.wrap(forgedRecord13(bits, random)), System.nanoTime());
                }
                assertEquals(DtlsState.FAILED, peer.state(), "the peer did not fail");

                var failed = MediaTransportTest.next(events, MediaTransportEvent.Failed.class);
                var failure = assertInstanceOf(MediaTransportFailure.DtlsFailed.class, failed.failure());
                var known = transport.dtls().orElseThrow().failure().flatMap(DtlsException::alert);
                assertEquals(Optional.of(DtlsAlert.BAD_RECORD_MAC), known,
                        "the DTLS transport knows the peer's alert");
                assertEquals(known, failure.alert(), "the alert the Failed event reports");
            } finally {
                peer.close();
                path.close();
            }
        }
    }
}
