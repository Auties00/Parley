package com.github.auties00.parley.transport;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.MemoryDatagramPath;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.PathMigration;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.net.Scheduler;
import com.github.auties00.parley.net.SwitchableDatagramTransport;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Moving keyed SRTP from one path to another while it carries a stream: [SwitchableDatagramTransport] switches the
/// path under the SRTP contexts, and [PathMigration] keeps the old path delivering through a grace period, so the
/// stream arrives whole and in order.
@DisplayName("Path migration")
@Timeout(60)
class PathMigrationTest {
    private static final long SSRC = 0x1234;

    /// {@return an RTP packet of `sequence` with a 100-byte payload and room for the SRTP tag}
    private static ByteBuffer rtp(int sequence) {
        var packet = ByteBuffer.allocate(12 + 100 + 32);
        packet.put((byte) 0x80).put((byte) 96).putShort((short) sequence).putInt(sequence * 960).putInt((int) SSRC);
        packet.put(new byte[100]);
        return packet.flip();
    }

    /// The two ends of a keyed SRTP stream over switchable paths.
    private record Ends(SwitchableDatagramTransport senderPath, SwitchableDatagramTransport receiverPath,
                        SrtpTransport sender, SrtpTransport receiver, List<Integer> received) implements AutoCloseable {
        static Ends over(MemoryDatagramPath[] first) {
            var senderPath = SwitchableDatagramTransport.over(first[0]);
            var receiverPath = SwitchableDatagramTransport.over(first[1]);
            var local = SrtpKeyedTest.key(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, 1);
            var remote = SrtpKeyedTest.key(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, 2);
            var sender = SrtpTransport.keyed(senderPath, SrtpKeying.directional(local, remote), SrtpOptions.DEFAULT);
            var receiver = SrtpTransport.keyed(receiverPath, SrtpKeying.directional(remote, local), SrtpOptions.DEFAULT);
            var received = new CopyOnWriteArrayList<Integer>();
            receiver.setRtpReceiver((packet, _) -> received.add(packet.getShort(packet.position() + 2) & 0xFFFF));
            return new Ends(senderPath, receiverPath, sender, receiver, received);
        }

        @Override
        public void close() {
            sender.close();
            receiver.close();
            senderPath.close();
            receiverPath.close();
        }
    }

    /// {@return the integers `0` to `count - 1`}
    private static List<Integer> upTo(int count) {
        var expected = new ArrayList<Integer>(count);
        for (var sequence = 0; sequence < count; sequence++) {
            expected.add(sequence);
        }
        return expected;
    }

    @Test
    @DisplayName("moves an SRTP stream under traffic with no packet lost or reordered")
    void underTraffic() throws Exception {
        var scheduler = Scheduler.deterministic();
        var runtime = ParleyRuntime.builder().scheduler(scheduler).build();
        var first = MemoryDatagramPath.pair("first");
        var second = MemoryDatagramPath.pair("second");
        try (var ends = Ends.over(first)) {
            var halfway = new CountDownLatch(1);
            var migrated = new CountDownLatch(1);
            var failure = new AtomicReference<Throwable>();
            var sender = Thread.ofPlatform().start(() -> {
                try {
                    for (var sequence = 0; sequence < 4000; sequence++) {
                        if (sequence == 3000) {
                            // the last 1,000 packets leave strictly after the switch
                            migrated.await();
                        }
                        ends.sender().sendRtp(rtp(sequence));
                        if (sequence == 1000) {
                            halfway.countDown();
                        }
                    }
                } catch (Throwable exception) {
                    failure.set(exception);
                }
            });
            assertTrue(halfway.await(10, TimeUnit.SECONDS));
            var receiving = PathMigration.move(ends.receiverPath(), second[1], Duration.ofSeconds(2), runtime);
            var sending = PathMigration.move(ends.senderPath(), second[0], Duration.ofSeconds(2), runtime);
            migrated.countDown();
            sender.join(Duration.ofSeconds(20));
            if (failure.get() != null) {
                throw new AssertionError(failure.get());
            }
            assertFalse(sending.isDone(), "the grace period ended before the clock moved");
            scheduler.advance(Duration.ofSeconds(2));
            // the grace period ended on the scheduler, which hands the close of the old paths to threads of their own
            assertTrue(sending.awaitDone(Duration.ofSeconds(5)) && receiving.awaitDone(Duration.ofSeconds(5)));
            assertEquals(PathMigration.Outcome.COMPLETED, sending.outcome());
            assertEquals(upTo(4000), ends.received());
            assertTrue(first[0].isClosed() && first[1].isClosed(), "the old path outlived its grace period");
            assertTrue(second[0].sent() >= 1000, "the stream did not move: " + second[0].sent());
            assertEquals(4000, first[0].sent() + second[0].sent());
            assertEquals(4000, ends.receiver().statistics().rtpPacketsReceived());
        }
    }

    @Test
    @DisplayName("keeps delivering what was in flight on the old path through the grace period")
    void inFlightThroughGrace() throws Exception {
        var scheduler = Scheduler.deterministic();
        var runtime = ParleyRuntime.builder().scheduler(scheduler).build();
        var first = MemoryDatagramPath.pair("first");
        var second = MemoryDatagramPath.pair("second");
        // the old path's last packets are still on their way when the switch happens
        var delayed = new DelayedPath(first[0], new ArrayList<>());
        var senderPath = SwitchableDatagramTransport.over(delayed);
        var receiverPath = SwitchableDatagramTransport.over(first[1]);
        var local = SrtpKeyedTest.key(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, 1);
        var remote = SrtpKeyedTest.key(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, 2);
        var received = new CopyOnWriteArrayList<Integer>();
        try (var sender = SrtpTransport.keyed(senderPath, SrtpKeying.directional(local, remote), SrtpOptions.DEFAULT);
             var receiver = SrtpTransport.keyed(receiverPath, SrtpKeying.directional(remote, local),
                     SrtpOptions.DEFAULT)) {
            receiver.setRtpReceiver((packet, _) -> received.add(packet.getShort(packet.position() + 2) & 0xFFFF));
            for (var sequence = 0; sequence < 10; sequence++) {
                sender.sendRtp(rtp(sequence));
            }
            var receiving = PathMigration.move(receiverPath, second[1], Duration.ofMillis(500), runtime);
            var sending = PathMigration.move(senderPath, second[0], Duration.ofMillis(500), runtime);
            for (var sequence = 10; sequence < 20; sequence++) {
                sender.sendRtp(rtp(sequence));
            }
            assertEquals(List.of(10, 11, 12, 13, 14, 15, 16, 17, 18, 19), received);
            delayed.release();
            scheduler.advance(Duration.ofMillis(500));
            assertTrue(sending.awaitDone(Duration.ofSeconds(5)) && receiving.awaitDone(Duration.ofSeconds(5)));
            assertEquals(20, received.size(), "a packet in flight on the old path was lost");
            assertTrue(received.containsAll(upTo(20)));
            assertTrue(first[1].isClosed(), "the old path outlived its grace period");
        } finally {
            senderPath.close();
            receiverPath.close();
        }
    }

    /// A path that holds what it is sent until [#release()].
    private static class DelayedPath implements DatagramTransport {
        private final DatagramTransport delegate;
        private final List<ByteBuffer> held;

        DelayedPath(DatagramTransport delegate, List<ByteBuffer> held) {
            this.delegate = delegate;
            this.held = held;
        }

        @Override
        public synchronized void send(ByteBuffer datagram) {
            held.add(ByteBuffer.allocate(datagram.remaining()).put(datagram).flip());
        }

        synchronized void release() throws IOException {
            for (var datagram : held) {
                delegate.send(datagram);
            }
            held.clear();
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
            delegate.close();
        }
    }

    @Nested
    @DisplayName("hostile and racing callers")
    class Hostile {
        @Test
        @DisplayName("rolls back to the old path during the grace period and closes the new one")
        void rollBack() throws Exception {
            var scheduler = Scheduler.deterministic();
            var runtime = ParleyRuntime.builder().scheduler(scheduler).build();
            var first = MemoryDatagramPath.pair("first");
            var second = MemoryDatagramPath.pair("second");
            try (var ends = Ends.over(first)) {
                PathMigration.move(ends.receiverPath(), second[1], Duration.ofSeconds(1), runtime);
                var migration = PathMigration.move(ends.senderPath(), second[0], Duration.ofSeconds(1), runtime);
                ends.sender().sendRtp(rtp(0));
                assertTrue(migration.rollBack());
                assertFalse(migration.rollBack());
                assertEquals(PathMigration.Outcome.ROLLED_BACK, migration.outcome());
                assertSame(first[0], ends.senderPath().current());
                assertTrue(second[0].isClosed());
                ends.sender().sendRtp(rtp(1));
                scheduler.advance(Duration.ofSeconds(5));
                assertFalse(first[0].isClosed(), "a rolled-back migration retired the path it went back to");
                assertEquals(List.of(0, 1), ends.received());
            }
        }

        @Test
        @DisplayName("refuses a rollback once the transport switched again, and still retires the path it left")
        void rollBackAfterExternalSwitch() throws InterruptedException {
            var scheduler = Scheduler.deterministic();
            var runtime = ParleyRuntime.builder().scheduler(scheduler).build();
            var first = MemoryDatagramPath.pair("first");
            var second = MemoryDatagramPath.pair("second");
            var third = MemoryDatagramPath.pair("third");
            var path = SwitchableDatagramTransport.over(first[0]);
            try {
                var migration = PathMigration.move(path, second[0], Duration.ofSeconds(2), runtime);
                assertSame(second[0], path.switchTo(third[0]));
                assertFalse(migration.rollBack(), "rolled back onto a transport that switched again");
                assertFalse(migration.isDone(), "a refused rollback ended the migration");
                assertThrows(IllegalStateException.class, migration::outcome);
                assertSame(third[0], path.current());
                scheduler.advance(Duration.ofSeconds(2));
                assertTrue(migration.awaitDone(Duration.ofSeconds(5)));
                assertEquals(PathMigration.Outcome.COMPLETED, migration.outcome());
                assertTrue(first[0].isClosed(), "the path the migration left outlived its grace period");
                assertFalse(second[0].isClosed() || third[0].isClosed());
                assertEquals(List.of(second[0]), path.draining());
            } finally {
                path.close();
            }
        }

        @Test
        @DisplayName("completes early after the transport switched again, retiring only the path it left")
        void completeNowAfterExternalSwitch() {
            var scheduler = Scheduler.deterministic();
            var runtime = ParleyRuntime.builder().scheduler(scheduler).build();
            var first = MemoryDatagramPath.pair("first");
            var second = MemoryDatagramPath.pair("second");
            var third = MemoryDatagramPath.pair("third");
            var path = SwitchableDatagramTransport.over(first[0]);
            try {
                var migration = PathMigration.move(path, second[0], Duration.ofSeconds(2), runtime);
                path.switchTo(third[0]);
                migration.completeNow();
                assertTrue(migration.isDone());
                assertEquals(PathMigration.Outcome.COMPLETED, migration.outcome());
                assertTrue(first[0].isClosed());
                assertFalse(second[0].isClosed() || third[0].isClosed());
                assertEquals(0, scheduler.pendingTasks(), "the grace timer outlived the migration");
            } finally {
                path.close();
            }
        }

        @Test
        @DisplayName("retires every path left when moves race, so none stays draining")
        void racingMoves() throws Exception {
            var scheduler = Scheduler.deterministic();
            var runtime = ParleyRuntime.builder().scheduler(scheduler).build();
            for (var round = 0; round < 2000; round++) {
                var first = MemoryDatagramPath.pair("first");
                var second = MemoryDatagramPath.pair("second");
                var third = MemoryDatagramPath.pair("third");
                var path = SwitchableDatagramTransport.over(first[0]);
                var barrier = new java.util.concurrent.CyclicBarrier(2);
                var migrations = new CopyOnWriteArrayList<PathMigration>();
                var failure = new AtomicReference<Throwable>();
                var movers = new ArrayList<Thread>();
                for (var target : List.of(second[0], third[0])) {
                    movers.add(Thread.ofPlatform().start(() -> {
                        try {
                            barrier.await();
                            migrations.add(PathMigration.move(path, target, Duration.ofSeconds(1), runtime));
                        } catch (Throwable throwable) {
                            failure.compareAndSet(null, throwable);
                        }
                    }));
                }
                for (var mover : movers) {
                    mover.join();
                }
                if (failure.get() != null) {
                    throw new AssertionError(failure.get());
                }
                scheduler.advance(Duration.ofSeconds(1));
                for (var migration : migrations) {
                    assertTrue(migration.awaitDone(Duration.ofSeconds(5)));
                    assertEquals(PathMigration.Outcome.COMPLETED, migration.outcome());
                    assertTrue(((MemoryDatagramPath) migration.previous()).isClosed(),
                            "round " + round + ": the path a migration left was never closed");
                }
                assertEquals(List.of(), path.draining(), "round " + round + ": a path stayed draining");
                assertTrue(first[0].isClosed());
                var current = path.current();
                assertFalse(((MemoryDatagramPath) current).isClosed());
                assertEquals(1, (second[0].isClosed() ? 1 : 0) + (third[0].isClosed() ? 1 : 0));
                path.close();
            }
        }

        @Test
        @DisplayName("closes the old path off the scheduler, so a close that blocks holds back no timer")
        void blockingCloseOffTheScheduler() throws Exception {
            var scheduler = Scheduler.deterministic();
            var runtime = ParleyRuntime.builder().scheduler(scheduler).build();
            var first = MemoryDatagramPath.pair("first");
            var second = MemoryDatagramPath.pair("second");
            var release = new CountDownLatch(1);
            var closer = new AtomicReference<Thread>();
            var blocking = new DelayedPath(first[0], new ArrayList<>()) {
                @Override
                public void close() {
                    closer.set(Thread.currentThread());
                    try {
                        release.await(10, TimeUnit.SECONDS);
                    } catch (InterruptedException exception) {
                        Thread.currentThread().interrupt();
                    }
                    super.close();
                }
            };
            var path = SwitchableDatagramTransport.over(blocking);
            try {
                var migration = PathMigration.move(path, second[0], Duration.ofSeconds(1), runtime);
                var other = new AtomicInteger();
                scheduler.schedule(Duration.ofSeconds(1).toNanos() + 1, other::incrementAndGet);
                var advancer = Thread.ofPlatform().start(() -> scheduler.advance(Duration.ofSeconds(2)));
                advancer.join(Duration.ofSeconds(5));
                assertFalse(advancer.isAlive(), "the old path's close blocked the scheduler");
                assertEquals(1, other.get(), "a timer due after the grace period did not run");
                release.countDown();
                assertTrue(migration.awaitDone(Duration.ofSeconds(5)));
                assertEquals(PathMigration.Outcome.COMPLETED, migration.outcome());
                assertTrue(first[0].isClosed());
                assertFalse(closer.get() == advancer, "the old path closed on the scheduler's thread");
            } finally {
                release.countDown();
                path.close();
            }
        }

        @Test
        @DisplayName("never leaves the old path discarding when the application switches back to it as the "
                + "migration detaches it")
        void switchBackWhileDetaching() throws Exception {
            var scheduler = Scheduler.deterministic();
            var runtime = ParleyRuntime.builder().scheduler(scheduler).build();
            var first = MemoryDatagramPath.pair("first");
            var second = MemoryDatagramPath.pair("second");
            var armed = new AtomicBoolean();
            var transports = new AtomicReference<SwitchableDatagramTransport>();
            var switcher = new AtomicReference<Thread>();
            var switched = new AtomicReference<Object>();
            var received = new CopyOnWriteArrayList<Integer>();
            var old = new DelayedPath(first[0], new ArrayList<>()) {
                private volatile PacketReceiver last;

                @Override
                public void setReceiver(PacketReceiver receiver) {
                    // the migration's detach replaces the receiver here: another thread switches back meanwhile
                    if (armed.getAndSet(false)) {
                        var self = this;
                        var thread = Thread.ofPlatform().start(() -> {
                            try {
                                switched.set(transports.get().switchTo(self));
                            } catch (RuntimeException exception) {
                                switched.set(exception);
                            }
                        });
                        switcher.set(thread);
                        try {
                            thread.join(Duration.ofMillis(300));
                        } catch (InterruptedException exception) {
                            Thread.currentThread().interrupt();
                        }
                    }
                    last = receiver;
                    super.setReceiver(receiver);
                }

                @Override
                public void close() {
                    // the switch back has settled before the path closes; a path it made current again must still
                    // hand its datagrams to the transport
                    var thread = switcher.get();
                    if (thread != null && !first[0].isClosed()) {
                        try {
                            thread.join(Duration.ofSeconds(5));
                        } catch (InterruptedException exception) {
                            Thread.currentThread().interrupt();
                        }
                        if (transports.get().current() == this) {
                            last.receive(ByteBuffer.wrap(new byte[]{7}), 0);
                        }
                    }
                    super.close();
                }
            };
            var path = SwitchableDatagramTransport.over(old);
            transports.set(path);
            path.setReceiver((packet, _) -> received.add(packet.get(packet.position()) & 0xFF));
            try {
                var migration = PathMigration.move(path, second[0], Duration.ofSeconds(1), runtime);
                armed.set(true);
                migration.completeNow();
                switcher.get().join();
                assertTrue(migration.awaitDone(Duration.ofSeconds(5)));
                if (switched.get() instanceof RuntimeException refused) {
                    assertTrue(refused instanceof IllegalStateException, "the switch failed otherwise: " + refused);
                    assertSame(second[0], path.current());
                    assertTrue(first[0].isClosed(), "the old path outlived the migration");
                } else {
                    assertSame(old, path.current());
                    assertEquals(List.of(7), received, "the path switched back to discards what it receives");
                }
            } finally {
                path.close();
            }
        }

        @Test
        @DisplayName("refuses to switch back to the old path while its close, off the scheduler, has not returned")
        void switchBackWhileClosing() throws Exception {
            var scheduler = Scheduler.deterministic();
            var runtime = ParleyRuntime.builder().scheduler(scheduler).build();
            var first = MemoryDatagramPath.pair("first");
            var second = MemoryDatagramPath.pair("second");
            var entered = new CountDownLatch(1);
            var release = new CountDownLatch(1);
            var blocking = new DelayedPath(first[0], new ArrayList<>()) {
                @Override
                public void close() {
                    entered.countDown();
                    try {
                        release.await(10, TimeUnit.SECONDS);
                    } catch (InterruptedException exception) {
                        Thread.currentThread().interrupt();
                    }
                    super.close();
                }
            };
            var path = SwitchableDatagramTransport.over(blocking);
            try {
                var migration = PathMigration.move(path, second[0], Duration.ofSeconds(1), runtime);
                scheduler.advance(Duration.ofSeconds(1));
                assertTrue(entered.await(5, TimeUnit.SECONDS), "the old path's close never started");
                assertThrows(IllegalStateException.class, () -> path.switchTo(blocking),
                        "switched back to a path whose close was under way");
                assertSame(second[0], path.current());
                release.countDown();
                assertTrue(migration.awaitDone(Duration.ofSeconds(5)));
                assertEquals(PathMigration.Outcome.COMPLETED, migration.outcome());
                assertTrue(first[0].isClosed());
                assertFalse(second[0].isClosed(), "the close of the old path took the current one");
            } finally {
                release.countDown();
                path.close();
            }
        }

        @Test
        @DisplayName("reports only the final outcome, never one it revises, to a reader racing the end")
        void outcomeIsFinal() throws Exception {
            var runtime = ParleyRuntime.builder().scheduler(Scheduler.deterministic()).build();
            for (var round = 0; round < 2000; round++) {
                var first = MemoryDatagramPath.pair("first");
                var second = MemoryDatagramPath.pair("second");
                var path = SwitchableDatagramTransport.over(first[0]);
                var migration = PathMigration.move(path, second[0], Duration.ofSeconds(1), runtime);
                path.close();
                var seen = new CopyOnWriteArrayList<PathMigration.Outcome>();
                var stop = new AtomicBoolean();
                var reader = Thread.ofPlatform().start(() -> {
                    while (!stop.get()) {
                        try {
                            seen.add(migration.outcome());
                        } catch (IllegalStateException notYet) {
                            Thread.onSpinWait();
                        }
                    }
                });
                migration.completeNow();
                stop.set(true);
                reader.join();
                assertEquals(PathMigration.Outcome.CLOSED, migration.outcome());
                for (var outcome : seen) {
                    assertEquals(PathMigration.Outcome.CLOSED, outcome, "round " + round + ": a revised outcome");
                }
            }
        }

        @Test
        @DisplayName("survives the transport closing during the grace period")
        void closedDuringGrace() {
            var scheduler = Scheduler.deterministic();
            var runtime = ParleyRuntime.builder().scheduler(scheduler).build();
            var first = MemoryDatagramPath.pair("first");
            var second = MemoryDatagramPath.pair("second");
            var path = SwitchableDatagramTransport.over(first[0]);
            var migration = PathMigration.move(path, second[0], Duration.ofSeconds(1), runtime);
            path.close();
            assertTrue(first[0].isClosed() && second[0].isClosed());
            scheduler.advance(Duration.ofSeconds(2));
            assertTrue(migration.isDone());
            assertEquals(PathMigration.Outcome.CLOSED, migration.outcome());
            assertThrows(IllegalStateException.class, () -> PathMigration.move(path, first[1], Duration.ZERO, runtime));
            assertThrows(ClosedChannelException.class, () -> path.send(ByteBuffer.allocate(4)));
        }

        @Test
        @DisplayName("refuses a negative grace and a move onto the current path")
        void refuses() {
            var first = MemoryDatagramPath.pair("first");
            var path = SwitchableDatagramTransport.over(first[0]);
            assertThrows(IllegalArgumentException.class,
                    () -> PathMigration.move(path, first[1], Duration.ofMillis(-1)));
            assertThrows(IllegalArgumentException.class, () -> PathMigration.move(path, first[0], Duration.ZERO));
            path.close();
        }

        @Test
        @DisplayName("loses nothing while many threads send and the path switches back and forth")
        void racingSwitches() throws Exception {
            var paths = new ArrayList<MemoryDatagramPath[]>();
            for (var index = 0; index < 40; index++) {
                paths.add(MemoryDatagramPath.pair("path-" + index));
            }
            var received = new AtomicInteger();
            var concurrent = new AtomicInteger();
            var overlaps = new AtomicInteger();
            var receiverPath = SwitchableDatagramTransport.over(paths.getFirst()[1]);
            receiverPath.setReceiver((_, _) -> {
                if (concurrent.incrementAndGet() > 1) {
                    overlaps.incrementAndGet();
                }
                received.incrementAndGet();
                concurrent.decrementAndGet();
            });
            var senderPath = SwitchableDatagramTransport.over(paths.getFirst()[0]);
            var stop = new AtomicBoolean();
            var failures = new AtomicInteger();
            var sent = new AtomicInteger();
            var senders = new ArrayList<Thread>();
            for (var thread = 0; thread < 4; thread++) {
                senders.add(Thread.ofPlatform().start(() -> {
                    var datagram = ByteBuffer.allocate(64);
                    while (!stop.get()) {
                        try {
                            senderPath.send(datagram.clear());
                            sent.incrementAndGet();
                        } catch (IOException exception) {
                            failures.incrementAndGet();
                        }
                    }
                }));
            }
            for (var index = 1; index < paths.size(); index++) {
                receiverPath.switchTo(paths.get(index)[1]);
                senderPath.switchTo(paths.get(index)[0]);
                Thread.sleep(2);
            }
            stop.set(true);
            for (var thread : senders) {
                thread.join();
            }
            assertEquals(0, failures.get(), "a send failed while the path switched");
            assertEquals(sent.get(), received.get(), "a datagram was lost across the switches");
            assertEquals(0, overlaps.get(), "two paths delivered to the receiver at once");
            assertEquals(paths.size() - 1, senderPath.switches());
            assertEquals(paths.size() - 1, senderPath.draining().size());
            for (var draining : senderPath.draining()) {
                assertTrue(senderPath.retire(draining));
            }
            assertTrue(paths.getFirst()[0].isClosed());
            senderPath.close();
            receiverPath.close();
            assertTrue(paths.getLast()[0].isClosed() && paths.getLast()[1].isClosed());
        }
    }
}
