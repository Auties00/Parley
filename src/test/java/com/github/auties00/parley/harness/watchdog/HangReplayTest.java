package com.github.auties00.parley.harness.watchdog;

import com.github.auties00.parley.datachannel.DataChannel;
import com.github.auties00.parley.datachannel.DataChannelInit;
import com.github.auties00.parley.datachannel.DataChannelMessage;
import com.github.auties00.parley.datachannel.SctpConfig;
import com.github.auties00.parley.datachannel.SctpTransport;
import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.dtls.DtlsConfig;
import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.dtls.DtlsTransport;
import com.github.auties00.parley.dtls.DtlsVersion;
import com.github.auties00.parley.net.MemoryDatagramPath;
import com.github.auties00.parley.net.PathMigration;
import com.github.auties00.parley.net.SwitchableDatagramTransport;
import com.github.auties00.parley.transport.SrtpTransport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The DTLS, DTLS-SRTP and SCTP-over-DTLS pairs replayed in the shape that hangs: an in-memory path that delivers
/// each datagram on the sender's thread, so a lock a layer holds while it sends is held while the other end
/// receives, and both ends sending at once, with and without a path migration in the middle.
///
/// Every scenario has one outside definition of right: no thread waits forever (the hang watchdog and the
/// lock-order checker of [WatchdogExtension] apply to every test), and on a lossless path every record, packet and
/// reliable message arrives once. CI runs these with `-Phang`, under spinning CPU burners
/// (`-Dparley.hang.burners`) and `-XX:ActiveProcessorCount=2`, where the schedules that hang are likely; the
/// iteration count is `parley.hang.iterations`.
@Tag("hang")
@DisplayName("Hang replay: DTLS pairs delivering on the sender's thread, both ends sending")
@Timeout(300)
class HangReplayTest {
    private static final int ITERATIONS = Integer.getInteger("parley.hang.iterations", 5);
    private static final int MESSAGES = 400;

    /// Two DTLS ends over switchable in-memory paths, with a second pair of paths to move to.
    private record Ends(SwitchableDatagramTransport clientPath, SwitchableDatagramTransport serverPath,
                        DtlsTransport client, DtlsTransport server, MemoryDatagramPath[] second)
            implements AutoCloseable {
        static Ends over(DtlsVersion version, boolean srtp) throws Exception {
            var first = MemoryDatagramPath.pair("first");
            var second = MemoryDatagramPath.pair("second");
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
            var serverThread = Thread.ofPlatform().name("hang-replay-server-handshake").start(() -> {
                try {
                    if (srtp) {
                        server.handshake(DtlsRole.SERVER, clientCertificate.fingerprints(), Duration.ofSeconds(60));
                    } else {
                        server.handshakeWithoutSrtp(DtlsRole.SERVER, clientCertificate.fingerprints(),
                                Duration.ofSeconds(60));
                    }
                } catch (Throwable throwable) {
                    failure.compareAndSet(null, throwable);
                }
            });
            if (srtp) {
                client.handshake(DtlsRole.CLIENT, serverCertificate.fingerprints(), Duration.ofSeconds(60));
            } else {
                client.handshakeWithoutSrtp(DtlsRole.CLIENT, serverCertificate.fingerprints(), Duration.ofSeconds(60));
            }
            serverThread.join(Duration.ofSeconds(60));
            if (failure.get() != null) {
                throw new AssertionError(failure.get());
            }
            return new Ends(clientPath, serverPath, client, server, second);
        }

        /// Moves both ends onto the second paths, the server first.
        List<PathMigration> move() {
            return List.of(PathMigration.move(serverPath, second[1], Duration.ofMillis(300)),
                    PathMigration.move(clientPath, second[0], Duration.ofMillis(300)));
        }

        @Override
        public void close() {
            client.close();
            server.close();
            clientPath.close();
            serverPath.close();
        }
    }

    /// Runs `body` on two platform threads at once, one per end, and fails with the first failure.
    private static void bothWays(ThrowingSide client, ThrowingSide server) throws Exception {
        var start = new CountDownLatch(1);
        var failure = new AtomicReference<Throwable>();
        var threads = new ArrayList<Thread>();
        for (var side : List.of(client, server)) {
            threads.add(Thread.ofPlatform().name("hang-replay-sender").start(() -> {
                try {
                    start.await();
                    side.run();
                } catch (Throwable throwable) {
                    failure.compareAndSet(null, throwable);
                }
            }));
        }
        start.countDown();
        for (var thread : threads) {
            thread.join();
        }
        if (failure.get() != null) {
            throw new AssertionError(failure.get());
        }
    }

    /// One end's sending.
    @FunctionalInterface
    private interface ThrowingSide {
        void run() throws Exception;
    }

    private static void await(BooleanSupplier condition, String what) throws InterruptedException {
        var deadline = System.nanoTime() + Duration.ofSeconds(60).toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("timed out waiting for " + what);
            }
            Thread.sleep(2);
        }
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = DtlsVersion.class, names = {"DTLS_1_2", "DTLS_1_3"})
    @DisplayName("DTLS application data both ways at once arrives whole, with no hang")
    void applicationData(DtlsVersion version) throws Exception {
        for (var iteration = 0; iteration < ITERATIONS; iteration++) {
            try (var ends = Ends.over(version, false)) {
                var atServer = ConcurrentHashMap.<String>newKeySet();
                var atClient = ConcurrentHashMap.<String>newKeySet();
                ends.server().applicationData().setReceiver((packet, _) -> atServer.add(text(packet)));
                ends.client().applicationData().setReceiver((packet, _) -> atClient.add(text(packet)));
                bothWays(() -> {
                    for (var index = 0; index < MESSAGES; index++) {
                        ends.client().applicationData().send(utf8("to server " + index));
                    }
                }, () -> {
                    for (var index = 0; index < MESSAGES; index++) {
                        ends.server().applicationData().send(utf8("to client " + index));
                    }
                });
                await(() -> atServer.size() == MESSAGES && atClient.size() == MESSAGES, "every record");
                assertEquals(MESSAGES, atServer.size());
                assertEquals(MESSAGES, atClient.size());
            }
        }
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = DtlsVersion.class, names = {"DTLS_1_2", "DTLS_1_3"})
    @DisplayName("DTLS-SRTP packets both ways at once arrive whole, with no hang")
    void srtp(DtlsVersion version) throws Exception {
        for (var iteration = 0; iteration < ITERATIONS; iteration++) {
            try (var ends = Ends.over(version, true);
                 var client = SrtpTransport.dtlsSrtp(ends.client());
                 var server = SrtpTransport.dtlsSrtp(ends.server())) {
                var atServer = new AtomicLong();
                var atClient = new AtomicLong();
                server.setRtpReceiver((_, _) -> atServer.incrementAndGet());
                client.setRtpReceiver((_, _) -> atClient.incrementAndGet());
                bothWays(() -> {
                    for (var index = 0; index < MESSAGES; index++) {
                        client.sendRtp(rtp(index, 0x1111));
                    }
                }, () -> {
                    for (var index = 0; index < MESSAGES; index++) {
                        server.sendRtp(rtp(index, 0x2222));
                    }
                });
                await(() -> atServer.get() == MESSAGES && atClient.get() == MESSAGES, "every SRTP packet");
                assertEquals(0, client.statistics().authenticationFailures() + server.statistics().authenticationFailures());
            }
        }
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = DtlsVersion.class, names = {"DTLS_1_2", "DTLS_1_3"})
    @DisplayName("SCTP over DTLS, both ways at once, arrives whole and in order, with no hang")
    void sctpOverDtls(DtlsVersion version) throws Exception {
        for (var iteration = 0; iteration < ITERATIONS; iteration++) {
            sctp(version, false);
        }
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = DtlsVersion.class, names = {"DTLS_1_2", "DTLS_1_3"})
    @DisplayName("SCTP over DTLS, both ways at once across a path migration, arrives whole and in order, with no hang")
    void sctpOverDtlsAcrossMigration(DtlsVersion version) throws Exception {
        for (var iteration = 0; iteration < ITERATIONS; iteration++) {
            sctp(version, true);
        }
    }

    private static void sctp(DtlsVersion version, boolean migrate) throws Exception {
        try (var ends = Ends.over(version, false)) {
            var clientSctp = SctpTransport.over(ends.client(), SctpConfig.defaults());
            var serverSctp = SctpTransport.over(ends.server(), SctpConfig.defaults());
            try (clientSctp; serverSctp) {
                var failure = new AtomicReference<Throwable>();
                var started = Thread.ofPlatform().name("hang-replay-sctp-server").start(() -> {
                    try {
                        serverSctp.start(DtlsRole.SERVER, SctpConfig.DEFAULT_PORT, Duration.ofSeconds(60));
                    } catch (Throwable throwable) {
                        failure.compareAndSet(null, throwable);
                    }
                });
                clientSctp.start(DtlsRole.CLIENT, SctpConfig.DEFAULT_PORT, Duration.ofSeconds(60));
                started.join(Duration.ofSeconds(60));
                if (failure.get() != null) {
                    throw new AssertionError(failure.get());
                }
                var init = DataChannelInit.reliable().withNegotiatedId(1);
                var atClient = clientSctp.createDataChannel("replay", init);
                var atServer = serverSctp.createDataChannel("replay", init);
                assertTrue(atClient.awaitOpen(Duration.ofSeconds(30)) && atServer.awaitOpen(Duration.ofSeconds(30)),
                        "the data channel did not open");
                var halfway = new CountDownLatch(2);
                var migrations = new AtomicReference<List<PathMigration>>(List.of());
                var mover = migrate ? Thread.ofPlatform().name("hang-replay-mover").start(() -> {
                    try {
                        halfway.await();
                        migrations.set(ends.move());
                    } catch (Throwable throwable) {
                        failure.compareAndSet(null, throwable);
                    }
                }) : null;
                bothWays(() -> send(atClient, "to server ", halfway), () -> send(atServer, "to client ", halfway));
                assertEquals(expected("to server "), receiveAll(atServer), "a message to the server was lost or reordered");
                assertEquals(expected("to client "), receiveAll(atClient), "a message to the client was lost or reordered");
                if (mover != null) {
                    mover.join(Duration.ofSeconds(60));
                    if (failure.get() != null) {
                        throw new AssertionError(failure.get());
                    }
                    for (var migration : migrations.get()) {
                        assertTrue(migration.awaitDone(Duration.ofSeconds(30)), "a migration did not finish");
                        assertEquals(PathMigration.Outcome.COMPLETED, migration.outcome());
                    }
                }
            }
        }
    }

    private static void send(DataChannel channel, String prefix, CountDownLatch halfway) throws Exception {
        for (var index = 0; index < MESSAGES; index++) {
            channel.send(prefix + index);
            if (index == MESSAGES / 2) {
                halfway.countDown();
            }
        }
    }

    private static List<String> expected(String prefix) {
        var result = new ArrayList<String>(MESSAGES);
        for (var index = 0; index < MESSAGES; index++) {
            result.add(prefix + index);
        }
        return result;
    }

    private static List<String> receiveAll(DataChannel channel) throws Exception {
        var received = new ArrayList<String>(MESSAGES);
        while (received.size() < MESSAGES) {
            var message = channel.receive(Duration.ofSeconds(60));
            assertTrue(message.isPresent(), "only " + received.size() + " of " + MESSAGES + " messages arrived");
            received.add(((DataChannelMessage.Text) message.get()).value());
        }
        return received;
    }

    private static ByteBuffer utf8(String text) {
        return ByteBuffer.wrap(text.getBytes(StandardCharsets.UTF_8));
    }

    private static String text(ByteBuffer packet) {
        var bytes = new byte[packet.remaining()];
        packet.get(bytes);
        return new String(bytes, StandardCharsets.UTF_8);
    }

    /// {@return an RTP packet (RFC 3550 section 5.1) of `sequence` and `ssrc`, with room for the SRTP tag}
    private static ByteBuffer rtp(int sequence, int ssrc) {
        var packet = ByteBuffer.allocate(12 + 100 + 32);
        packet.put((byte) 0x80).put((byte) 96).putShort((short) sequence).putInt(sequence * 960).putInt(ssrc);
        packet.put(new byte[100]);
        return packet.flip();
    }
}
