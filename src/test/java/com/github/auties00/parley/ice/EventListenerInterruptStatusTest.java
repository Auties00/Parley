package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// An ICE agent's event listener that leaves its thread's interrupt status set (the idiom after catching an
/// `InterruptedException` from a blocking call it made) must still get the later events: here the end of gathering,
/// which the agent reaches and reports through [IceAgent#gatheringState()].
@DisplayName("an ICE event listener that restores its interrupt status")
@Timeout(30)
class EventListenerInterruptStatusTest {
    @Test
    @DisplayName("still receives the events raised after it")
    void laterEventsDelivered() throws Exception {
        var events = new CopyOnWriteArrayList<IceEvent>();
        var stack = new MemoryNetworkStack(new MemoryNetworkStack.Network(),
                List.of(new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral("10.0.0.1"), 24, false, false, false)));
        try (var agent = IceAgent.builder().networkStack(stack).tcpCandidates(false).eventListener(event -> {
            events.add(event);
            if (events.size() == 1) {
                Thread.currentThread().interrupt();
            }
        }).build()) {
            agent.gather();
            assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(5)), "gathering did not complete");
            var deadline = System.nanoTime() + Duration.ofSeconds(3).toNanos();
            while (System.nanoTime() < deadline && !completeReported(events)) {
                Thread.sleep(20);
            }
            assertTrue(completeReported(events), "the agent completed gathering, but the listener only got " + events);
        }
    }

    private static boolean completeReported(List<IceEvent> events) {
        return events.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE));
    }
}
