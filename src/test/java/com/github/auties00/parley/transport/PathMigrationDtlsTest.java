package com.github.auties00.parley.transport;

import com.github.auties00.parley.datachannel.DataChannel;
import com.github.auties00.parley.datachannel.DataChannelInit;
import com.github.auties00.parley.datachannel.DataChannelMessage;
import com.github.auties00.parley.datachannel.SctpConfig;
import com.github.auties00.parley.datachannel.SctpTransport;
import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.dtls.DtlsConfig;
import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.dtls.DtlsState;
import com.github.auties00.parley.dtls.DtlsTransport;
import com.github.auties00.parley.dtls.DtlsVersion;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.MemoryDatagramPath;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.net.PathMigration;
import com.github.auties00.parley.net.SwitchableDatagramTransport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A DTLS association, and SCTP or DTLS-SRTP over it, kept across a [PathMigration] of the
/// [SwitchableDatagramTransport] under it: both ends move to another path while traffic flows, nothing is
/// renegotiated (no handshake record crosses the new path), no record is lost, refused or replayed, keys update and
/// `close_notify` arrive over the new path, and the SRTP rollover counter carries over a sequence wrap after the
/// move. The new path reports a different datagram size, which the DTLS layer follows.
@DisplayName("Path migration under DTLS")
@Timeout(120)
class PathMigrationDtlsTest {
    /// The DTLS content type of a handshake record, which a fresh or renegotiated handshake starts with.
    private static final int HANDSHAKE = 22;

    /// The datagram size the new path reports.
    private static final int WIDE = 1400;

    /// A memory path that reports its own datagram size, refuses a larger datagram, and counts the handshake records
    /// sent over it.
    private static final class SizedPath implements DatagramTransport {
        private final MemoryDatagramPath delegate;
        private final int maxDatagramSize;
        private final AtomicLong handshakeRecords = new AtomicLong();
        private final AtomicLong sent = new AtomicLong();

        SizedPath(MemoryDatagramPath delegate, int maxDatagramSize) {
            this.delegate = delegate;
            this.maxDatagramSize = maxDatagramSize;
        }

        @Override
        public void send(ByteBuffer datagram) throws IOException {
            if (datagram.remaining() > maxDatagramSize) {
                throw new IOException("a datagram of " + datagram.remaining() + " bytes on a path of "
                        + maxDatagramSize);
            }
            if (datagram.hasRemaining() && (datagram.get(datagram.position()) & 0xFF) == HANDSHAKE) {
                handshakeRecords.incrementAndGet();
            }
            sent.incrementAndGet();
            delegate.send(datagram);
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
            delegate.setReceiver(receiver);
        }

        @Override
        public int maxDatagramSize() {
            return maxDatagramSize;
        }

        @Override
        public void close() {
            delegate.close();
        }

        boolean isClosed() {
            return delegate.isClosed();
        }
    }

    /// The two ends of a DTLS association over switchable paths, and the paths they move to.
    private record Ends(SwitchableDatagramTransport clientPath, SwitchableDatagramTransport serverPath,
                        DtlsTransport client, DtlsTransport server, MemoryDatagramPath[] first,
                        SizedPath[] second) implements AutoCloseable {
        static Ends over(DtlsVersion version, boolean srtp) throws Exception {
            var first = MemoryDatagramPath.pair("first");
            var secondPair = MemoryDatagramPath.pair("second");
            var second = new SizedPath[]{new SizedPath(secondPair[0], WIDE), new SizedPath(secondPair[1], WIDE)};
            var clientPath = SwitchableDatagramTransport.over(first[0]);
            var serverPath = SwitchableDatagramTransport.over(first[1]);
            var clientCertificate = DtlsCertificate.generateEcdsa();
            var serverCertificate = DtlsCertificate.generateEcdsa();
            var clientConfig = DtlsConfig.of(clientCertificate).withVersions(Set.of(version));
            var serverConfig = DtlsConfig.of(serverCertificate).withVersions(Set.of(version));
            if (!srtp) {
                clientConfig = clientConfig.withSrtpProfiles(List.of());
                serverConfig = serverConfig.withSrtpProfiles(List.of());
            }
            var client = DtlsTransport.over(clientPath, clientConfig);
            var server = DtlsTransport.over(serverPath, serverConfig);
            var failure = new AtomicReference<Throwable>();
            var serverThread = Thread.ofPlatform().start(() -> {
                try {
                    if (srtp) {
                        server.handshake(DtlsRole.SERVER, clientCertificate.fingerprints(), Duration.ofSeconds(30));
                    } else {
                        server.handshakeWithoutSrtp(DtlsRole.SERVER, clientCertificate.fingerprints(),
                                Duration.ofSeconds(30));
                    }
                } catch (Throwable throwable) {
                    failure.compareAndSet(null, throwable);
                }
            });
            if (srtp) {
                client.handshake(DtlsRole.CLIENT, serverCertificate.fingerprints(), Duration.ofSeconds(30));
            } else {
                client.handshakeWithoutSrtp(DtlsRole.CLIENT, serverCertificate.fingerprints(), Duration.ofSeconds(30));
            }
            serverThread.join(Duration.ofSeconds(30));
            if (failure.get() != null) {
                throw new AssertionError(failure.get());
            }
            return new Ends(clientPath, serverPath, client, server, first, second);
        }

        /// Moves both ends onto the second path, the server first, as a relay's failover would, and returns the
        /// two migrations.
        List<PathMigration> move() {
            return List.of(PathMigration.move(serverPath, second[1], Duration.ofMillis(300)),
                    PathMigration.move(clientPath, second[0], Duration.ofMillis(300)));
        }

        /// {@return the records both ends dropped so far, for any reason}
        long dropped() {
            return client.statistics().recordsDropped() + server.statistics().recordsDropped();
        }

        /// Checks that the association survived: nothing renegotiated over the new path, no record dropped since
        /// `droppedBefore` was read.
        void assertKept(DtlsVersion version, long droppedBefore) {
            assertEquals(0, second[0].handshakeRecords.get() + second[1].handshakeRecords.get(),
                    "a handshake record crossed the new path");
            assertEquals(droppedBefore, dropped(), "a record was dropped or refused after the move");
            for (var transport : List.of(client, server)) {
                var statistics = transport.statistics();
                assertEquals(version, statistics.version().orElseThrow());
                assertEquals(0, statistics.authenticationFailures(), "a record failed authentication");
            }
        }

        @Override
        public void close() {
            client.close();
            server.close();
            clientPath.close();
            serverPath.close();
        }
    }

    /// Waits in real time until `condition` holds.
    private static void await(BooleanSupplier condition, String what) throws InterruptedException {
        var deadline = System.nanoTime() + Duration.ofSeconds(20).toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("timed out waiting for " + what);
            }
            Thread.sleep(2);
        }
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = DtlsVersion.class, names = {"DTLS_1_2", "DTLS_1_3"})
    @DisplayName("keeps a DTLS association and SCTP over it across a move under traffic, with no handshake")
    void sctpOverDtls(DtlsVersion version) throws Exception {
        try (var ends = Ends.over(version, false)) {
            var clientSctp = SctpTransport.over(ends.client(), SctpConfig.defaults());
            var serverSctp = SctpTransport.over(ends.server(), SctpConfig.defaults());
            try (clientSctp; serverSctp) {
                var started = Thread.ofPlatform().start(() -> {
                    try {
                        serverSctp.start(DtlsRole.SERVER, SctpConfig.DEFAULT_PORT, Duration.ofSeconds(30));
                    } catch (Exception exception) {
                        throw new AssertionError(exception);
                    }
                });
                clientSctp.start(DtlsRole.CLIENT, SctpConfig.DEFAULT_PORT, Duration.ofSeconds(30));
                started.join(Duration.ofSeconds(30));
                var init = DataChannelInit.reliable().withNegotiatedId(1);
                var sending = clientSctp.createDataChannel("moving", init);
                var receiving = serverSctp.createDataChannel("moving", init);
                assertTrue(sending.awaitOpen(Duration.ofSeconds(10)) && receiving.awaitOpen(Duration.ofSeconds(10)));
                var narrowSize = ends.client().applicationData().maxDatagramSize();
                var droppedBefore = ends.dropped();

                var count = 3000;
                var halfway = new CountDownLatch(1);
                var moved = new CountDownLatch(1);
                var failure = new AtomicReference<Throwable>();
                var sender = Thread.ofPlatform().start(() -> {
                    try {
                        for (var index = 0; index < count; index++) {
                            sending.send("message " + index);
                            if (index == count / 3) {
                                halfway.countDown();
                            }
                            if (index == 2 * count / 3) {
                                // the last third leaves strictly after the move
                                moved.await();
                            }
                        }
                    } catch (Throwable throwable) {
                        failure.compareAndSet(null, throwable);
                    }
                });
                assertTrue(halfway.await(20, TimeUnit.SECONDS));
                var migrations = ends.move();
                moved.countDown();
                var received = receiveAll(receiving, count);
                sender.join(Duration.ofSeconds(20));
                if (failure.get() != null) {
                    throw new AssertionError(failure.get());
                }
                for (var index = 0; index < count; index++) {
                    assertEquals("message " + index, received.get(index), "an SCTP message was lost or reordered");
                }
                for (var migration : migrations) {
                    assertTrue(migration.awaitDone(Duration.ofSeconds(10)));
                    assertEquals(PathMigration.Outcome.COMPLETED, migration.outcome());
                }
                assertTrue(ends.first()[0].isClosed() && ends.first()[1].isClosed());
                assertTrue(ends.second()[0].sent.get() > 0 && ends.second()[1].sent.get() > 0,
                        "the association did not move");
                assertNotEquals(narrowSize, ends.client().applicationData().maxDatagramSize(),
                        "the DTLS layer kept the old path's datagram size");

                // the association keeps working on the new path only: keys update, messages flow, the close arrives
                if (version == DtlsVersion.DTLS_1_3) {
                    ends.client().updateKeys(true);
                }
                sending.send("after the move");
                assertEquals("after the move", text(receiving.receive(Duration.ofSeconds(10)).orElseThrow()));
                receiving.send("and back");
                assertEquals("and back", text(sending.receive(Duration.ofSeconds(10)).orElseThrow()));
                ends.assertKept(version, droppedBefore);
                ends.client().close();
                await(() -> ends.server().state() == DtlsState.CLOSED, "the close_notify over the new path");
                assertEquals(0, ends.second()[0].handshakeRecords.get() + ends.second()[1].handshakeRecords.get());
            }
        }
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = DtlsVersion.class, names = {"DTLS_1_2", "DTLS_1_3"})
    @DisplayName("keeps DTLS-SRTP keyed across a move, the SRTP index carrying on over a sequence wrap")
    void dtlsSrtp(DtlsVersion version) throws Exception {
        try (var ends = Ends.over(version, true)) {
            try (var sender = SrtpTransport.dtlsSrtp(ends.client());
                 var receiver = SrtpTransport.dtlsSrtp(ends.server())) {
                var received = new CopyOnWriteArrayList<Integer>();
                receiver.setRtpReceiver((packet, _) -> received.add(packet.getShort(packet.position() + 2) & 0xFFFF));
                // sequence numbers from 64000 wrap past 65535 after the move, so the receiver's rollover counter has
                // to carry on from the state built on the old path
                var count = 3000;
                var start = 64_000;
                var droppedBefore = ends.dropped();
                for (var index = 0; index < count; index++) {
                    if (index == 1000) {
                        for (var migration : ends.move()) {
                            assertTrue(migration.awaitDone(Duration.ofSeconds(10)));
                        }
                    }
                    sender.sendRtp(rtp((start + index) & 0xFFFF));
                }
                await(() -> received.size() == count, "every SRTP packet");
                var expected = new ArrayList<Integer>(count);
                for (var index = 0; index < count; index++) {
                    expected.add((start + index) & 0xFFFF);
                }
                assertEquals(expected, received);
                var statistics = receiver.statistics();
                assertEquals(count, statistics.rtpPacketsReceived());
                assertEquals(0, statistics.authenticationFailures(), "the SRTP index did not carry over");
                assertEquals(0, statistics.replayedPackets());
                assertTrue(ends.first()[0].isClosed() && ends.first()[1].isClosed());
                assertTrue(ends.second()[0].sent.get() >= count - 1000);
                ends.assertKept(version, droppedBefore);
            }
        }
    }

    @Test
    @DisplayName("keeps the association when the move is rolled back during the grace period")
    void rollBack() throws Exception {
        try (var ends = Ends.over(DtlsVersion.DTLS_1_2, false)) {
            var received = new CopyOnWriteArrayList<String>();
            ends.server().applicationData().setReceiver((packet, _) -> {
                var bytes = new byte[packet.remaining()];
                packet.get(bytes);
                received.add(new String(bytes, java.nio.charset.StandardCharsets.UTF_8));
            });
            var droppedBefore = ends.dropped();
            // the server stays on the new path, still delivering from the old one through its grace period
            PathMigration.move(ends.serverPath(), ends.second()[1], Duration.ofSeconds(30));
            var migration = PathMigration.move(ends.clientPath(), ends.second()[0], Duration.ofSeconds(30));
            ends.client().applicationData().send(ByteBuffer.wrap("on the new path".getBytes()));
            assertTrue(migration.rollBack());
            ends.client().applicationData().send(ByteBuffer.wrap("back on the old path".getBytes()));
            await(() -> received.size() == 2, "both records");
            assertEquals(List.of("on the new path", "back on the old path"), received);
            assertTrue(ends.second()[0].isClosed());
            ends.assertKept(DtlsVersion.DTLS_1_2, droppedBefore);
        }
    }

    /// Receives `count` text messages.
    private static List<String> receiveAll(DataChannel channel, int count) throws Exception {
        var received = new ArrayList<String>(count);
        while (received.size() < count) {
            var message = channel.receive(Duration.ofSeconds(20));
            assertTrue(message.isPresent(), "only " + received.size() + " of " + count + " messages arrived");
            received.add(text(message.get()));
        }
        return received;
    }

    /// {@return the text of a text message}
    private static String text(DataChannelMessage message) {
        return ((DataChannelMessage.Text) message).value();
    }

    /// {@return an RTP packet of `sequence` with a 100-byte payload and room for the SRTP tag}
    private static ByteBuffer rtp(int sequence) {
        var packet = ByteBuffer.allocate(12 + 100 + 32);
        packet.put((byte) 0x80).put((byte) 96).putShort((short) sequence).putInt(sequence * 960).putInt(0x4321);
        packet.put(new byte[100]);
        return packet.flip();
    }
}
