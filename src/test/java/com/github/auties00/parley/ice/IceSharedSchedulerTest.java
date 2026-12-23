package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.DeterministicScheduler;
import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import com.github.auties00.parley.net.Scheduler;
import com.github.auties00.parley.stun.StunClass;
import com.github.auties00.parley.stun.StunFormatException;
import com.github.auties00.parley.stun.StunMessage;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// An ICE agent given a runtime with a public [Scheduler] runs its timers there and starts no timer thread: under a
/// [DeterministicScheduler] its checks leave exactly when the test moves time.
@DisplayName("IceAgent on a runtime scheduler")
@Timeout(60)
class IceSharedSchedulerTest {
    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    private static long requestsTo(MemoryNetworkStack.Network network, String ip) {
        return network.sent().stream()
                .filter(sent -> sent.to().getAddress().getHostAddress().equals(ip))
                .map(sent -> {
                    try {
                        return StunMessage.decode(sent.buffer());
                    } catch (StunFormatException exception) {
                        throw new AssertionError(exception);
                    }
                })
                .filter(message -> message.messageClass() == StunClass.REQUEST)
                .count();
    }

    private static void await(BooleanSupplier condition) throws InterruptedException {
        var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("timed out");
            }
            Thread.sleep(5);
        }
    }

    @Test
    @DisplayName("paces and retransmits checks only as the deterministic clock moves, with no timer thread")
    void deterministicChecks() throws Exception {
        var scheduler = Scheduler.deterministic();
        var timerThreads = new AtomicInteger();
        var runtime = ParleyRuntime.builder()
                .scheduler(scheduler)
                .threads(ParleyThreadRole.TIMER, task -> {
                    timerThreads.incrementAndGet();
                    return Thread.ofVirtual().unstarted(task);
                })
                .build();
        var network = new MemoryNetworkStack.Network();
        var events = new CopyOnWriteArrayList<IceEvent>();
        try (var agent = IceAgent.builder()
                .runtime(runtime)
                .networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.1"))))
                .tcpCandidates(false)
                .eventListener(events::add)
                .build()) {
            agent.gather();
            await(() -> events.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE)));
            agent.setRemoteParameters(IceParameters.generate());
            agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 10.0.0.2 9000 typ host"));
            agent.addRemoteCandidate(IceCandidate.parse("candidate:2 1 udp 2130706175 10.0.0.3 9000 typ host"));
            agent.endOfRemoteCandidates();
            // real time passing moves nothing
            Thread.sleep(200);
            assertEquals(0, network.sent().size());
            scheduler.runDue();
            assertEquals(1, requestsTo(network, "10.0.0.2"));
            assertEquals(0, requestsTo(network, "10.0.0.3"));
            scheduler.advance(Duration.ofMillis(50));
            assertEquals(1, requestsTo(network, "10.0.0.3"));
            scheduler.advance(Duration.ofMillis(449));
            assertEquals(1, requestsTo(network, "10.0.0.2"));
            scheduler.advance(Duration.ofMillis(1));
            assertEquals(2, requestsTo(network, "10.0.0.2"));
            assertEquals(IceTransportState.CHECKING, agent.state());
            scheduler.advance(Duration.ofSeconds(60));
            await(() -> agent.state() == IceTransportState.FAILED);
            assertEquals(0, timerThreads.get(), "the agent started a timer thread beside the scheduler");
        }
        assertEquals(0, scheduler.pendingTasks(), "a closed agent left tasks on the shared scheduler");
        var after = new AtomicInteger();
        scheduler.schedule(0, after::incrementAndGet);
        scheduler.runDue();
        assertEquals(1, after.get(), "the agent closed the scheduler it shares");
    }
}
