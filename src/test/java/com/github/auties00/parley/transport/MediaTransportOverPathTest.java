package com.github.auties00.parley.transport;

import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.net.MemoryDatagramPath;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.PathMigration;
import com.github.auties00.parley.net.Scheduler;
import com.github.auties00.parley.net.SwitchableDatagramTransport;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A media transport built over a path the application opened: keyed by DTLS-SRTP, by the application's own keys or
/// not at all, closing the path with itself, and moving with the path under it.
@DisplayName("MediaTransport over a given path")
@Timeout(60)
class MediaTransportOverPathTest {
    private static ByteBuffer rtp(int sequence) {
        var packet = ByteBuffer.allocate(12 + 40 + 32);
        packet.put((byte) 0x80).put((byte) 96).putShort((short) sequence).putInt(0).putInt(0x4242)
                .put(new byte[40]);
        return packet.flip();
    }

    private static void await(java.util.function.BooleanSupplier condition) throws InterruptedException {
        var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("timed out");
            }
            Thread.sleep(5);
        }
    }

    @Test
    @DisplayName("carries media keyed with the application's keys, and closes the path with itself")
    void keyed() throws Exception {
        var link = MemoryDatagramPath.pair("keyed");
        var local = SrtpKeyedTest.key(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, 21);
        var remote = SrtpKeyedTest.key(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, 22);
        var received = new CopyOnWriteArrayList<Integer>();
        var events = new CopyOnWriteArrayList<MediaTransportEvent>();
        try (var left = MediaTransport.builder().eventListener(events::add).buildOver(link[0]);
             var right = MediaTransport.builder()
                     .rtpReceiver((packet, _) -> received.add(packet.getShort(packet.position() + 2) & 0xFFFF))
                     .buildOver(link[1])) {
            assertTrue(left.iceAgent().isEmpty() && left.localAddress().isEmpty());
            assertThrows(IllegalStateException.class, () -> left.establishPlain(new InetSocketAddress(9)));
            left.establishKeyed(SrtpKeying.directional(local, remote), Duration.ZERO);
            right.establishKeyed(SrtpKeying.directional(remote, local), Duration.ZERO);
            assertThrows(IllegalStateException.class, () -> left.establishKeyed(SrtpKeying.directional(local, remote), Duration.ZERO));
            for (var sequence = 0; sequence < 3; sequence++) {
                left.sendRtp(rtp(sequence));
            }
            assertEquals(List.of(0, 1, 2), received);
            await(() -> events.stream().anyMatch(MediaTransportEvent.Established.class::isInstance));
            var established = events.stream().filter(MediaTransportEvent.Established.class::isInstance)
                    .map(MediaTransportEvent.Established.class::cast).findFirst().orElseThrow();
            var protection = assertInstanceOf(MediaTransportProtection.Keyed.class, established.protection());
            assertEquals(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, protection.suite());
            assertTrue(protection.isProtected());
            assertTrue(right.statistics().lastMediaNanos().isPresent());
        }
        assertTrue(link[0].isClosed() && link[1].isClosed(), "the transport left its path open");
    }

    @Test
    @DisplayName("runs a DTLS-SRTP handshake over the path")
    void dtlsSrtp() throws Exception {
        var link = MemoryDatagramPath.pair("dtls");
        var received = new CopyOnWriteArrayList<Integer>();
        try (var left = MediaTransport.builder().buildOver(link[0]);
             var right = MediaTransport.builder()
                     .rtpReceiver((packet, _) -> received.add(packet.getShort(packet.position() + 2) & 0xFFFF))
                     .buildOver(link[1])) {
            var failure = new AtomicReference<Throwable>();
            var server = Thread.ofPlatform().start(() -> {
                try {
                    right.establishDtlsSrtp(DtlsRole.SERVER, left.fingerprints(), Duration.ofSeconds(10));
                } catch (Throwable exception) {
                    failure.set(exception);
                }
            });
            var profile = left.establishDtlsSrtp(DtlsRole.CLIENT, right.fingerprints(), Duration.ofSeconds(10));
            server.join();
            assertEquals(null, failure.get());
            assertTrue(left.dtls().isPresent());
            left.sendRtp(rtp(7));
            await(() -> received.contains(7));
            assertEquals(profile, right.dtls().orElseThrow().srtpProfile().orElseThrow());
        }
    }

    @Test
    @DisplayName("keeps its media flowing while the switchable path under it migrates")
    void overMigratingPath() throws Exception {
        var scheduler = Scheduler.deterministic();
        var runtime = ParleyRuntime.builder().scheduler(scheduler).build();
        var first = MemoryDatagramPath.pair("first");
        var second = MemoryDatagramPath.pair("second");
        var leftPath = SwitchableDatagramTransport.over(first[0]);
        var rightPath = SwitchableDatagramTransport.over(first[1]);
        var received = new CopyOnWriteArrayList<Integer>();
        try (var left = MediaTransport.builder().runtime(runtime).buildOver(leftPath);
             var right = MediaTransport.builder().runtime(runtime)
                     .rtpReceiver((packet, _) -> received.add(packet.getShort(packet.position() + 2) & 0xFFFF))
                     .buildOver(rightPath)) {
            left.establishPlain(Duration.ZERO);
            right.establishPlain(Duration.ZERO);
            left.sendRtp(rtp(0));
            var receiving = PathMigration.move(rightPath, second[1], Duration.ofSeconds(1), runtime);
            var sending = PathMigration.move(leftPath, second[0], Duration.ofSeconds(1), runtime);
            left.sendRtp(rtp(1));
            scheduler.advance(Duration.ofSeconds(1));
            left.sendRtp(rtp(2));
            assertEquals(List.of(0, 1, 2), received);
            // the grace period ended on the scheduler, which hands the close of the old paths to threads of their own
            assertTrue(sending.awaitDone(Duration.ofSeconds(5)) && receiving.awaitDone(Duration.ofSeconds(5)));
            assertTrue(first[0].isClosed(), "the old path outlived the grace period");
            assertEquals(2, second[0].sent());
        }
        assertTrue(second[0].isClosed() && second[1].isClosed());
    }
}
