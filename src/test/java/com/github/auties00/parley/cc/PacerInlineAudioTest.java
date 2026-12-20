package com.github.auties00.parley.cc;

import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the pacer's inline path for unpaced audio: the packet leaves on the scheduling thread when no audio waits
/// or is being sent ahead of it, and queues behind such audio otherwise, so audio keeps its scheduling order whichever
/// thread sends it. Most tests run the pacer's real thread on platform threads.
@DisplayName("Pacer inline audio")
class PacerInlineAudioTest {
    private static Pacer threaded(boolean paceAudio) {
        return new Pacer(System::nanoTime, 8_000_000, Duration.ofSeconds(2).toNanos(), paceAudio,
                Thread.ofPlatform().name("test-pacer-", 0).daemon().factory(), _ -> {
        });
    }

    @Test
    @Timeout(10)
    @DisplayName("sends audio on the scheduling thread before schedule returns")
    void inline() {
        try (var pacer = threaded(false)) {
            var threads = new ArrayList<Thread>();
            for (var index = 0; index < 20; index++) {
                pacer.schedule(ByteBuffer.allocate(100), Priority.AUDIO, 1,
                        _ -> threads.add(Thread.currentThread()));
                assertEquals(index + 1, threads.size(), "the packet left before schedule returned");
            }
            assertTrue(threads.stream().allMatch(thread -> thread == Thread.currentThread()));
            assertEquals(20, pacer.inlinePackets());
            assertEquals(20, pacer.sentPackets());
            assertEquals(2_000, pacer.sentBytes());
        }
    }

    @Test
    @Timeout(10)
    @DisplayName("queues audio behind audio being sent, which then leaves in scheduling order on the pacer's thread")
    void behindInFlight() throws Exception {
        try (var pacer = threaded(false)) {
            var order = new CopyOnWriteArrayList<Integer>();
            var entered = new CountDownLatch(1);
            var release = new CountDownLatch(1);
            var done = new CountDownLatch(3);
            var first = Thread.ofPlatform().start(() -> pacer.schedule(ByteBuffer.allocate(100), Priority.AUDIO, 1,
                    _ -> {
                        entered.countDown();
                        try {
                            release.await();
                        } catch (InterruptedException exception) {
                            Thread.currentThread().interrupt();
                        }
                        order.add(1);
                        done.countDown();
                    }));
            assertTrue(entered.await(5, TimeUnit.SECONDS));
            var pacerThreads = new CopyOnWriteArrayList<String>();
            pacer.schedule(ByteBuffer.allocate(100), Priority.AUDIO, 1, _ -> {
                pacerThreads.add(Thread.currentThread().getName());
                order.add(2);
                done.countDown();
            });
            pacer.schedule(ByteBuffer.allocate(100), Priority.AUDIO, 1, _ -> {
                pacerThreads.add(Thread.currentThread().getName());
                order.add(3);
                done.countDown();
            });
            assertEquals(2, pacer.queuedPackets(), "audio behind an audio send waits");
            Thread.sleep(50);
            assertTrue(order.isEmpty(), "nothing overtakes the audio being sent");
            release.countDown();
            first.join();
            assertTrue(done.await(5, TimeUnit.SECONDS));
            assertEquals(List.of(1, 2, 3), order);
            assertTrue(pacerThreads.stream().allMatch(name -> name.startsWith("test-pacer-")), pacerThreads.toString());
            assertEquals(1, pacer.inlinePackets());
        }
    }

    @Test
    @Timeout(10)
    @DisplayName("queues audio scheduled while earlier audio still waits in the queue")
    void behindQueued() throws Exception {
        var clock = new FakeClock(0);
        try (var pacer = new Pacer(clock, 80_000, Duration.ofSeconds(2).toNanos(), false, null, _ -> {
        })) {
            var order = new ArrayList<Integer>();
            var entered = new CountDownLatch(1);
            var release = new CountDownLatch(1);
            var sender = Thread.ofPlatform().start(() -> pacer.schedule(ByteBuffer.allocate(100), Priority.AUDIO, 1,
                    _ -> {
                        entered.countDown();
                        try {
                            release.await();
                        } catch (InterruptedException exception) {
                            Thread.currentThread().interrupt();
                        }
                        synchronized (order) {
                            order.add(1);
                        }
                    }));
            assertTrue(entered.await(5, TimeUnit.SECONDS));
            pacer.schedule(ByteBuffer.allocate(100), Priority.AUDIO, 1, _ -> order.add(2));
            assertEquals(Long.MAX_VALUE, pacer.process(clock.nanos()), "the queued audio waits for the send");
            release.countDown();
            sender.join();
            // The inline send ended, but the queued packet is still ahead of the next one
            pacer.schedule(ByteBuffer.allocate(100), Priority.AUDIO, 1, _ -> order.add(3));
            assertEquals(2, pacer.queuedPackets());
            pacer.process(clock.nanos());
            assertEquals(List.of(1, 2, 3), order);
        }
    }

    @Test
    @DisplayName("never sends audio inline when the configuration paces it")
    void paced() {
        var clock = new FakeClock(0);
        try (var pacer = new Pacer(clock, 80_000, Duration.ofSeconds(2).toNanos(), true, null, _ -> {
        })) {
            var sent = new ArrayList<Integer>();
            pacer.schedule(ByteBuffer.allocate(100), Priority.AUDIO, 1, _ -> sent.add(1));
            assertTrue(sent.isEmpty());
            assertEquals(1, pacer.queuedPackets());
            pacer.process(0);
            assertEquals(List.of(1), sent);
            assertEquals(0, pacer.inlinePackets());
        }
    }

    @Test
    @DisplayName("counts an inline packet's bytes against the pacing budget, so video waits for them")
    void budget() {
        var clock = new FakeClock(0);
        try (var pacer = new Pacer(clock, 80_000, Duration.ofSeconds(2).toNanos(), false, null, _ -> {
        })) {
            var sent = new ArrayList<Priority>();
            pacer.process(0);
            pacer.schedule(ByteBuffer.allocate(1_000), Priority.AUDIO, 1, _ -> sent.add(Priority.AUDIO));
            pacer.schedule(ByteBuffer.allocate(100), Priority.VIDEO, 1, _ -> sent.add(Priority.VIDEO));
            var next = pacer.process(0);
            assertEquals(List.of(Priority.AUDIO), sent, "the debt the audio left holds the video");
            assertTrue(next > 0, "the pacer wakes once the debt drained");
            clock.set(next);
            pacer.process(next);
            assertEquals(List.of(Priority.AUDIO, Priority.VIDEO), sent);
        }
    }

    @Test
    @DisplayName("loses only the packet whose inline send fails, and drops audio scheduled after close")
    void failures() {
        var clock = new FakeClock(0);
        var pacer = new Pacer(clock, 80_000, Duration.ofSeconds(2).toNanos(), false, null, _ -> {
        });
        var sent = new ArrayList<Integer>();
        pacer.schedule(ByteBuffer.allocate(100), Priority.AUDIO, 1, _ -> {
            throw new java.io.IOException("refused");
        });
        pacer.schedule(ByteBuffer.allocate(100), Priority.AUDIO, 1, _ -> sent.add(2));
        assertEquals(1, pacer.failedPackets());
        assertEquals(List.of(2), sent);
        pacer.close();
        pacer.schedule(ByteBuffer.allocate(100), Priority.AUDIO, 1, _ -> sent.add(3));
        assertEquals(List.of(2), sent);
        assertTrue(pacer.isClosed());
    }
}
