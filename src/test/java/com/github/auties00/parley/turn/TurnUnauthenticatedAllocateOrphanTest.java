package com.github.auties00.parley.turn;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunMethod;
import com.github.auties00.parley.stun.StunTransactionId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A TURN client accepts an unchallenged Allocate success (the in-memory test relay of the suite relies on it), so
/// against a server that grants Allocates without a 401 challenge the first, unsigned Allocate creates the allocation.
/// When its success response is lost (the request times out, or the caller is interrupted), the client only remembers
/// the possible orphan for a signed Allocate: [TurnClient#close()] then never deletes the grant, and a retried
/// [TurnClient#allocate(TurnAllocationOptions,Duration)] runs into the 437 Allocation Mismatch the server answers on a
/// 5-tuple that already holds an allocation (RFC 8656 section 7.2), as fixed for signed Allocates in round 44
/// (round 46, bug 31).
@DisplayName("Unchallenged TURN Allocate whose response is lost")
@Timeout(60)
class TurnUnauthenticatedAllocateOrphanTest {
    /// A relay that grants every Allocate without a challenge, but whose answer to the first one never arrives.
    private static final class LossyUnchallengedRelay {
        private final AtomicReference<StunTransactionId> granted = new AtomicReference<>();
        private volatile boolean first = true;
        private volatile int deletions;
        private volatile boolean allocateAfterDeletion;

        List<ByteBuffer> answer(StunMessage request) {
            if (StunMethod.ALLOCATE.equals(request.method())) {
                if (deletions > 0) {
                    allocateAfterDeletion = true;
                }
                if (first) {
                    // granted, but every copy of the success response is lost on the way
                    first = false;
                    granted.set(request.transactionId());
                    return List.of();
                }
                if (granted.get() != null && !granted.get().equals(request.transactionId())) {
                    return List.of(request.errorResponse(437, "Allocation Mismatch", List.of()).encode(true));
                }
                if (granted.get() != null) {
                    return List.of();
                }
                granted.set(request.transactionId());
                return List.of(request.successResponse(List.of(
                        new StunAttribute.XorRelayedAddress(new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 50000)),
                        new StunAttribute.Lifetime(Duration.ofMinutes(10)))).encode(true));
            }
            if (StunMethod.REFRESH.equals(request.method())) {
                var lifetime = request.attribute(StunAttribute.Lifetime.class).map(StunAttribute.Lifetime::lifetime);
                if (granted.get() == null) {
                    return List.of(request.errorResponse(437, "Allocation Mismatch", List.of()).encode(true));
                }
                if (lifetime.isPresent() && lifetime.get().isZero()) {
                    deletions++;
                    granted.set(null);
                }
                return List.of(request.successResponse(List.of(new StunAttribute.Lifetime(
                        lifetime.orElse(Duration.ofMinutes(10))))).encode(true));
            }
            return List.of();
        }
    }

    private static TurnClient connect(ScriptedTurnServer server) throws IOException {
        return TurnClient.connect(server.turnServer(), server.credentials(),
                NetworkStack.system(Thread.ofVirtual().factory()), MonotonicClock.system(), Duration.ofSeconds(5));
    }

    @Test
    @DisplayName("a retried allocate deletes the orphan of the timed-out one first and succeeds")
    void retrySucceeds() throws Exception {
        var relay = new LossyUnchallengedRelay();
        try (var server = new ScriptedTurnServer((self, request) -> relay.answer(request)); var client = connect(server)) {
            assertThrows(IOException.class, () -> client.allocate(TurnAllocationOptions.IPV4, Duration.ofMillis(1500)));
            assertDoesNotThrow(() -> client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(5)),
                    "the retried Allocate ran into the allocation the lost one left on the server");
        }
    }

    @Test
    @DisplayName("close() deletes the allocation a timed-out unchallenged Allocate may have been granted")
    void deletedOnClose() throws Exception {
        var relay = new LossyUnchallengedRelay();
        try (var server = new ScriptedTurnServer((self, request) -> relay.answer(request))) {
            var client = connect(server);
            assertThrows(IOException.class, () -> client.allocate(TurnAllocationOptions.IPV4, Duration.ofMillis(1500)));
            client.close();
            assertTrue(relay.deletions > 0, "close() left the granted allocation on the server: no zero-lifetime Refresh");
        }
    }

    @Test
    @DisplayName("close() during a still retransmitting unchallenged Allocate stops it and deletes the allocation")
    void deletedOnCloseWhileRetransmitting() throws Exception {
        var relay = new LossyUnchallengedRelay();
        try (var server = new ScriptedTurnServer((self, request) -> relay.answer(request))) {
            var client = connect(server);
            var outcome = new AtomicReference<Throwable>();
            var allocating = Thread.ofVirtual().start(() -> {
                try {
                    client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(30));
                } catch (Throwable failure) {
                    outcome.set(failure);
                }
            });
            var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
            while (relay.first && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            client.close();
            allocating.join();
            assertInstanceOf(IOException.class, outcome.get());
            assertTrue(relay.deletions > 0, "close() left the granted allocation on the server: no zero-lifetime Refresh");
            Thread.sleep(1000);
            assertFalse(relay.allocateAfterDeletion, "the Allocate was retransmitted after close() deleted its allocation");
        }
    }
}
