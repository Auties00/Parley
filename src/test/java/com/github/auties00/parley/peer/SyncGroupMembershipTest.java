package com.github.auties00.parley.peer;

import com.github.auties00.parley.jitter.AudioPlayoutBuffer;
import com.github.auties00.parley.jitter.AudioPlayoutConfig;
import com.github.auties00.parley.jitter.SyncGroup;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.payload.PayloadFormat;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CyclicBarrier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the lip-sync group membership changes the transport backend makes from the RTP reader threads and the
/// wiring thread at once: a member that joins while the last other member leaves never lands in a group the map
/// already dropped.
@DisplayName("synchronization group membership")
class SyncGroupMembershipTest {
    /// {@return an Opus playout buffer}
    private static AudioPlayoutBuffer buffer() {
        return AudioPlayoutBuffer.create(PayloadFormat.of(Codec.opus()), AudioPlayoutConfig.defaults());
    }

    @Test
    @DisplayName("keeps a joining member in the mapped group while the group's last other member leaves")
    void joinRacesLeave() throws Exception {
        for (var round = 0; round < 2_000; round++) {
            var groups = new ConcurrentHashMap<String, SyncGroup>();
            var leaving = buffer();
            var joining = buffer();
            TransportBackend.joinSyncGroup(groups, "s", group -> group.add(leaving));
            var barrier = new CyclicBarrier(2);
            var leaver = Thread.ofPlatform().start(() -> {
                await(barrier);
                TransportBackend.leaveSyncGroup(groups, "s", group -> group.remove(leaving));
            });
            await(barrier);
            TransportBackend.joinSyncGroup(groups, "s", group -> group.add(joining));
            leaver.join();
            var group = groups.get("s");
            assertNotNull(group, "round " + round + ": the joined member's group is in the map");
            assertEquals(1, group.size(), "round " + round);
            leaving.close();
            joining.close();
        }
    }

    @Test
    @DisplayName("drops a group from the map once its last member leaves")
    void dropsEmptyGroup() {
        Map<String, SyncGroup> groups = new ConcurrentHashMap<>();
        var member = buffer();
        TransportBackend.joinSyncGroup(groups, "s", group -> group.add(member));
        TransportBackend.leaveSyncGroup(groups, "s", group -> group.remove(member));
        assertTrue(groups.isEmpty());
        member.close();
    }

    /// Waits at `barrier`, rethrowing a failure unchecked.
    private static void await(CyclicBarrier barrier) {
        try {
            barrier.await();
        } catch (Exception exception) {
            throw new IllegalStateException(exception);
        }
    }
}
