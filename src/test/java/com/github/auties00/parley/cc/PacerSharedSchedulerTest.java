package com.github.auties00.parley.cc;

import com.github.auties00.parley.net.DeterministicScheduler;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import com.github.auties00.parley.net.Scheduler;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A pacer built on a runtime with a scheduler paces as tasks of that scheduler and starts no thread: under a
/// deterministic scheduler its sends follow the simulated clock alone.
@DisplayName("Pacer on a runtime scheduler")
class PacerSharedSchedulerTest {
    /// One sent packet: its sequence and the simulated time it left at.
    private record Sent(int sequence, long nanos) {
    }

    /// {@return the packets a pacer sent, with the times they left at, relative to the start}
    private static List<Sent> pace() {
        var scheduler = Scheduler.deterministic();
        var pacerThreads = new AtomicInteger();
        var runtime = ParleyRuntime.builder()
                .scheduler(scheduler)
                .threads(ParleyThreadRole.PACER, task -> {
                    pacerThreads.incrementAndGet();
                    return Thread.ofVirtual().unstarted(task);
                })
                .build();
        var start = scheduler.nanos();
        var sent = new ArrayList<Sent>();
        try (var pacer = Pacer.builder(runtime).pacingRate(800_000).build()) {
            for (var sequence = 0; sequence < 20; sequence++) {
                var packet = ByteBuffer.allocate(1000);
                packet.putShort(0, (short) sequence);
                pacer.schedule(packet, Priority.VIDEO, 1, buffer -> sent.add(
                        new Sent(buffer.getShort(buffer.position()), scheduler.nanos() - start)));
            }
            assertEquals(List.of(), sent, "a paced packet left before the scheduler ran");
            scheduler.runDue();
            var first = sent.size();
            assertTrue(first > 0 && first < 20, "the first step sent " + first + " packets");
            scheduler.advance(Duration.ofMillis(500));
            assertEquals(20, sent.size());
            assertEquals(0, pacerThreads.get(), "the pacer started a thread beside the scheduler");
        }
        assertEquals(0, countLive(scheduler), "a closed pacer left a task on the shared scheduler");
        return sent;
    }

    /// {@return the tasks still pending on the scheduler}
    private static int countLive(DeterministicScheduler scheduler) {
        return scheduler.pendingTasks();
    }

    @Test
    @DisplayName("sends in order, spread over time at the pacing rate, identically on every run")
    void pacesDeterministically() {
        var first = pace();
        var second = pace();
        assertEquals(first, second);
        for (var index = 0; index < first.size(); index++) {
            assertEquals(index, first.get(index).sequence());
        }
        // 20 kB at 800 kbit/s takes 200 ms, less the burst the pacer lets out at once
        assertTrue(first.getLast().nanos() >= Duration.ofMillis(100).toNanos(),
                "the pacer sent too fast: " + first.getLast());
    }
}
