package com.github.auties00.parley.jitter;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.payload.PayloadFormat;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.concurrent.CyclicBarrier;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Checks that concurrent membership changes keep a stream in at most one group, and in it once.
class SyncGroupMembershipRaceTest {
    private static final int ROUNDS = 20_000;

    private static AudioPlayoutBuffer buffer() {
        return AudioPlayoutBuffer.create(PayloadFormat.of(Codec.opus()), AudioPlayoutConfig.defaults());
    }

    /// Runs `first` and `second` on two platform threads released together.
    private static void race(Runnable first, Runnable second) throws Exception {
        var barrier = new CyclicBarrier(2);
        var other = Thread.ofPlatform().start(() -> {
            try {
                barrier.await();
            } catch (Exception exception) {
                throw new RuntimeException(exception);
            }
            second.run();
        });
        barrier.await();
        first.run();
        other.join();
    }

    @Test
    @DisplayName("a buffer added to one group by two threads at once is a member once")
    void concurrentAddToOneGroup() throws Exception {
        for (var round = 0; round < ROUNDS; round++) {
            var group = SyncGroup.create();
            var buffer = buffer();
            race(() -> group.add(buffer), () -> group.add(buffer));
            assertEquals(1, group.size(), "round " + round + ": the buffer was added twice");
            group.remove(buffer);
            assertEquals(0, group.size(), "round " + round + ": the removed buffer is still a member");
            buffer.close();
        }
    }

    @Test
    @DisplayName("a buffer added to two groups by two threads at once is a member of exactly one")
    void concurrentAddToTwoGroups() throws Exception {
        for (var round = 0; round < ROUNDS; round++) {
            var first = SyncGroup.create();
            var second = SyncGroup.create();
            var buffer = buffer();
            race(() -> first.add(buffer), () -> second.add(buffer));
            assertEquals(1, first.size() + second.size(), "round " + round + ": the buffer belongs to both groups");
            buffer.close();
            assertEquals(0, first.size() + second.size(), "round " + round + ": the closed buffer is still a member");
        }
    }
}
