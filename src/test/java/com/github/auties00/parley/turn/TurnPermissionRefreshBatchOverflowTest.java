package com.github.auties00.parley.turn;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunMethod;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// [TurnAllocation#createPermissions(java.util.Collection,Duration)] documents that installed permissions are
/// refreshed for as long as the allocation lives, and the class that its refresh timer keeps the allocation alive.
/// The timer refreshes every permission that fell due in one CreatePermission request. Two requests that each fit a
/// STUN message (2800 IPv4 peers, 12 bytes of `XOR-PEER-ADDRESS` each) fall due together, and the merged request no
/// longer fits the 65535 bytes a STUN message's length counts: the permissions must still be refreshed (in requests
/// that fit), and the allocation too. One call with more peers than a request holds is split the same way.
///
/// The test pauses the client's clock while it installs the two batches, so both fall due at the same instant, as
/// two batches installed within the refresh timer's wake-up slack do.
@DisplayName("TURN permission refresh of two large CreatePermission batches")
@Timeout(60)
class TurnPermissionRefreshBatchOverflowTest {
    private static final int BATCH = 2800;

    /// A clock that runs with the system clock except while paused, and resumes from where it stopped.
    private static final class PausableClock implements MonotonicClock {
        private boolean paused;
        private long frozen;
        private long lag;

        @Override
        public synchronized long nanos() {
            return paused ? frozen : System.nanoTime() - lag;
        }

        synchronized void pause() {
            frozen = System.nanoTime() - lag;
            paused = true;
        }

        synchronized void resume() {
            lag = System.nanoTime() - frozen;
            paused = false;
        }
    }

    private static List<InetAddress> peers(int first) throws Exception {
        return peers(first, BATCH);
    }

    private static List<InetAddress> peers(int first, int count) throws Exception {
        var result = new ArrayList<InetAddress>(count);
        for (var i = first; i < first + count; i++) {
            result.add(InetAddress.getByAddress(new byte[]{10, (byte) (i >>> 16), (byte) (i >>> 8), (byte) i}));
        }
        return result;
    }

    private static ScriptedTurnServer server(InetSocketAddress relayed) throws Exception {
        return new ScriptedTurnServer((self, request) -> {
            if (!ScriptedTurnServer.signed(request)) {
                return List.of(ScriptedTurnServer.challenge(request, "nonce-1"));
            }
            if (StunMethod.ALLOCATE.equals(request.method())) {
                // four seconds, so the allocation is refreshed after two
                return List.<ByteBuffer>of(ScriptedTurnServer.success(request, List.of(
                        new StunAttribute.XorRelayedAddress(relayed),
                        new StunAttribute.XorMappedAddress(relayed),
                        new StunAttribute.Lifetime(Duration.ofSeconds(4)))));
            }
            if (StunMethod.REFRESH.equals(request.method())) {
                return List.of(ScriptedTurnServer.success(request, List.of(
                        new StunAttribute.Lifetime(Duration.ofSeconds(4)))));
            }
            return List.of(ScriptedTurnServer.success(request, List.of()));
        });
    }

    @Test
    @DisplayName("one call with more peers than a CreatePermission request holds installs them all")
    void largeCall() throws Exception {
        var relayed = new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 50_000);
        try (var server = server(relayed);
             var client = TurnClient.connect(server.turnServer(), server.credentials(), Duration.ofSeconds(5))) {
            var allocation = client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(5));
            var peers = peers(0, 3 * BATCH);
            var before = server.received().size();
            allocation.createPermissions(peers, Duration.ofSeconds(5));
            var asked = new HashSet<InetAddress>();
            for (var request : server.received().subList(before, server.received().size())) {
                if (StunMethod.CREATE_PERMISSION.equals(request.method())) {
                    request.attributes(StunAttribute.XorPeerAddress.class)
                            .forEach(peer -> asked.add(peer.address().getAddress()));
                }
            }
            assertTrue(asked.containsAll(peers), asked.size() + " of " + peers.size() + " peers were asked for");
        }
    }

    @Test
    @DisplayName("every permission and the allocation keep being refreshed after two large batches fall due together")
    void refreshed() throws Exception {
        var relayed = new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 50_000);
        var uncaught = new CopyOnWriteArrayList<Throwable>();
        try (var server = server(relayed)) {
            var stack = NetworkStack.system(Thread.ofVirtual()
                    .uncaughtExceptionHandler((_, failure) -> uncaught.add(failure)).factory());
            // permissions fall due one second after they are installed
            var timers = new TurnTimers(Duration.ofSeconds(60), Duration.ofSeconds(1), Duration.ofMinutes(9),
                    Duration.ofSeconds(1));
            var clock = new PausableClock();
            try (var client = TurnClient.connect(server.turnServer(), server.credentials(), stack, clock,
                    Duration.ofSeconds(5), timers)) {
                var allocation = client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(5));
                var first = peers(0);
                var second = peers(BATCH);
                clock.pause();
                allocation.createPermissions(first, Duration.ofSeconds(5));
                allocation.createPermissions(second, Duration.ofSeconds(5));
                clock.resume();
                var installedRequests = server.received().size();
                Thread.sleep(5_000);

                var refreshedPeers = new HashSet<InetAddress>();
                var allocationRefreshes = 0;
                var later = server.received().subList(installedRequests, server.received().size());
                for (var request : later) {
                    if (StunMethod.CREATE_PERMISSION.equals(request.method())) {
                        request.attributes(StunAttribute.XorPeerAddress.class)
                                .forEach(peer -> refreshedPeers.add(peer.address().getAddress()));
                    } else if (StunMethod.REFRESH.equals(request.method())) {
                        allocationRefreshes++;
                    }
                }
                var installed = new HashSet<>(first);
                installed.addAll(second);
                refreshedPeers.retainAll(installed);
                assertTrue(refreshedPeers.size() == 2 * BATCH && allocationRefreshes > 0, "in the five seconds after "
                        + "the two CreatePermission requests, " + refreshedPeers.size() + " of " + 2 * BATCH
                        + " permissions (due every second) and " + allocationRefreshes + " allocation Refreshes (due "
                        + "every two seconds) reached the server; the allocation still reports active="
                        + allocation.isActive() + "; the client's threads ended with " + uncaught);
            }
        }
    }
}
