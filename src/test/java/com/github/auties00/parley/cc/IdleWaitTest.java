package com.github.auties00.parley.cc;

import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.time.InstantSource;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ThreadFactory;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the threads of the feedback generators and of the pacer while they have nothing to do: each waits without
/// a deadline, so an idle connection costs no timed wake-ups, and the event that gives it work wakes it. The threads
/// are platform threads, whose state tells a wait without a deadline (`WAITING`) from a timed one.
@DisplayName("Idle waits")
class IdleWaitTest {
    private static final long MS = 1_000_000L;

    private final List<Thread> threads = new CopyOnWriteArrayList<>();
    private final ThreadFactory factory = task -> {
        var thread = Thread.ofPlatform().daemon().unstarted(task);
        threads.add(thread);
        return thread;
    };

    /// Asserts that the only thread started settles in a wait without a deadline: a thread that polls on a timer is
    /// never seen `WAITING`, and one that only passes through it is not seen there for 300 ms on end.
    private void assertWaitsUntimed(String what) throws InterruptedException {
        assertEquals(1, threads.size());
        var thread = threads.getFirst();
        var deadline = System.nanoTime() + 5_000 * MS;
        var since = Long.MIN_VALUE;
        while (System.nanoTime() < deadline) {
            if (thread.getState() != Thread.State.WAITING) {
                since = Long.MIN_VALUE;
            } else if (since == Long.MIN_VALUE) {
                since = System.nanoTime();
            } else if (System.nanoTime() - since >= 300 * MS) {
                return;
            }
            Thread.sleep(5);
        }
        throw new AssertionError(what + " never waited without a deadline; its thread is " + thread.getState());
    }

    private static void awaitSize(List<?> list, int size) throws InterruptedException {
        var deadline = System.nanoTime() + 5_000 * MS;
        while (list.size() < size && System.nanoTime() < deadline) {
            Thread.sleep(5);
        }
        assertTrue(list.size() >= size, "expected " + size + " but got " + list);
    }

    @Test
    @Timeout(30)
    @DisplayName("the RFC 8888 feedback generator waits without a deadline until a packet arrives, and again after "
            + "reporting it")
    void congestionControlFeedback() throws Exception {
        var out = new CopyOnWriteArrayList<RtcpPacket>();
        try (var generator = CongestionControlFeedbackGenerator.create(1, System::nanoTime, InstantSource.system(),
                out::add, Duration.ofMillis(20))) {
            generator.start(factory);
            assertWaitsUntimed("the idle generator");
            generator.onPacketReceived(7, 1, System.nanoTime());
            awaitSize(out, 1);
            assertWaitsUntimed("the generator that reported everything");
            generator.onPacketReceived(7, 2, System.nanoTime());
            awaitSize(out, 2);
        }
    }

    @Test
    @Timeout(30)
    @DisplayName("the transport-wide feedback generator waits without a deadline until a packet arrives, and again "
            + "after reporting it")
    void transportFeedback() throws Exception {
        var out = new CopyOnWriteArrayList<RtcpPacket>();
        try (var generator = TransportFeedbackGenerator.create(1, System::nanoTime, out::add)) {
            generator.setInterval(Duration.ofMillis(20));
            generator.start(factory);
            assertWaitsUntimed("the idle generator");
            generator.onPacketReceived(7, 1, System.nanoTime());
            awaitSize(out, 1);
            assertWaitsUntimed("the generator that reported everything");
            generator.onPacketReceived(7, 2, 1200, System.nanoTime());
            awaitSize(out, 2);
        }
    }

    @Test
    @Timeout(30)
    @DisplayName("the REMB generator waits without a deadline until it has an estimate, then reports every second")
    void remb() throws Exception {
        var out = new CopyOnWriteArrayList<RtcpPacket>();
        try (var generator = RembGenerator.create(1, System::nanoTime, out::add)) {
            generator.start(factory);
            assertWaitsUntimed("the generator without an estimate");
            // 600 ms of packets, 10 ms apart, the last arriving now: enough for the first estimate
            var now = System.nanoTime();
            for (var index = 0; index <= 60; index++) {
                var sendMillis = index * 10L;
                generator.onPacketReceived(7, (int) ((sendMillis << 18) / 1000) & 0xFFFFFF, 1000,
                        now - (60 - index) * 10 * MS);
            }
            // the first report is sent as the estimate is made, the second by the thread an interval later
            awaitSize(out, 2);
        }
    }

    @Test
    @Timeout(30)
    @DisplayName("the pacer waits without a deadline once it is application-limited with nothing queued, and a "
            + "scheduled packet wakes it")
    void pacer() throws Exception {
        var sent = new CopyOnWriteArrayList<Integer>();
        try (var pacer = new Pacer(System::nanoTime, 8_000_000, Duration.ofSeconds(2).toNanos(), false, factory,
                _ -> {
                })) {
            assertWaitsUntimed("the idle pacer");
            pacer.schedule(ByteBuffer.allocate(1000), Priority.VIDEO, 1, packet -> sent.add(packet.remaining()));
            awaitSize(sent, 1);
            assertWaitsUntimed("the pacer that sent everything");
            pacer.schedule(ByteBuffer.allocate(100), Priority.AUDIO, 2, packet -> sent.add(packet.remaining()));
            awaitSize(sent, 2);
        }
    }
}
