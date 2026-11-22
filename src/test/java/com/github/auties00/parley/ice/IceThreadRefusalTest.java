package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.turn.TestTurnServer;
import com.github.auties00.parley.turn.TurnTransport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicBoolean;

import static com.github.auties00.parley.ice.IceTestPeers.loopback;
import static com.github.auties00.parley.ice.IceTestPeers.loopbackBuilder;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// An agent whose thread factory refuses threads part way through a session, as a bounded or shutting-down executor
/// does: what the refused thread was for fails, and nothing leaks or stops for good.
@DisplayName("IceAgent with a refusing thread factory")
@Timeout(60)
class IceThreadRefusalTest {
    /// {@return whether the agent closed `socket` within `timeout`}
    private static boolean closedByAgent(Socket socket, Duration timeout) throws IOException {
        socket.setSoTimeout((int) timeout.toMillis());
        try {
            return socket.getInputStream().read() < 0;
        } catch (SocketTimeoutException stillOpen) {
            return false;
        } catch (IOException reset) {
            return true;
        }
    }

    @Test
    @DisplayName("a passive candidate closes the connection whose thread was refused and keeps accepting")
    void acceptLoopSurvivesRefusal() throws Exception {
        var refuse = new AtomicBoolean();
        var virtual = Thread.ofVirtual().name("refusal-", 0).factory();
        ThreadFactory factory = task -> refuse.get() ? null : virtual.newThread(task);
        try (var agent = loopbackBuilder().networkStack(NetworkStack.system(factory)).build()) {
            agent.gather();
            var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
            IceCandidate passive = null;
            while (passive == null && System.nanoTime() < deadline) {
                passive = agent.localCandidates().stream()
                        .filter(candidate -> candidate.tcpType().orElse(null) == IceTcpType.PASSIVE).findFirst()
                        .orElse(null);
                Thread.sleep(10);
            }
            assertTrue(passive != null, "no passive TCP candidate");
            refuse.set(true);
            try (var refused = new Socket(loopback(), passive.port())) {
                assertTrue(closedByAgent(refused, Duration.ofSeconds(5)), "the connection whose thread was refused leaked");
            }
            refuse.set(false);
            try (var accepted = new Socket(loopback(), passive.port())) {
                assertFalse(closedByAgent(accepted, Duration.ofMillis(500)),
                        "the passive candidate stopped accepting after one refusal");
            }
        }
    }

    @Test
    @DisplayName("reports a candidate error and leaves no allocation when the refresh thread of a TURN allocation is refused")
    void refusedTurnRefreshThread() throws Exception {
        try (var server = TestTurnServer.start()) {
            var virtual = Thread.ofVirtual().name("refusal-", 0).factory();
            // only the refresh thread is created inside the Allocate exchange
            ThreadFactory factory = task -> StackWalker.getInstance()
                    .walk(frames -> frames.anyMatch(frame -> frame.getMethodName().equals("allocateExchange")))
                    ? null : virtual.newThread(task);
            var turn = new IceServer(List.of(server.turnUri(TurnTransport.UDP)),
                    Optional.of(TestTurnServer.USERNAME), Optional.of(TestTurnServer.PASSWORD));
            var events = new CopyOnWriteArrayList<IceEvent>();
            try (var agent = loopbackBuilder().networkStack(NetworkStack.system(factory)).tcpCandidates(false)
                    .iceServers(List.of(turn)).eventListener(events::add).build()) {
                agent.gather();
                var deadline = System.nanoTime() + Duration.ofSeconds(15).toNanos();
                while (events.stream().noneMatch(event -> event instanceof IceEvent.CandidateError error
                        && error.server().equals(server.turnUri(TurnTransport.UDP)))) {
                    assertTrue(System.nanoTime() < deadline, "no candidate error for the TURN server");
                    Thread.sleep(10);
                }
                assertTrue(agent.localCandidates().stream().noneMatch(candidate -> candidate.type() == IceCandidateType.RELAY));
                assertEquals(0, server.activeAllocations(), "the server kept the allocation nothing refreshes");
                assertEquals(1, server.deallocations());
            }
        }
    }
}

