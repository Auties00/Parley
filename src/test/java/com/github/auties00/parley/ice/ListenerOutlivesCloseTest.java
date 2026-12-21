package com.github.auties00.parley.ice;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// [IceAgent#close()] ends every thread of the agent, the dispatcher that calls the event listener among them; a close
/// that only queues the dispatcher's end returns while the listener still takes the change to
/// [IceTransportState#CLOSED], so the listener here takes a while over it.
@DisplayName("closing an ICE agent whose event listener is busy")
@Timeout(30)
class ListenerOutlivesCloseTest {
    @Test
    @DisplayName("returns once the listener took the change to CLOSED and its thread ended")
    void closeAwaitsDispatcher() {
        var dispatcher = new AtomicReference<Thread>();
        var delivered = new AtomicBoolean();
        var agent = IceTestPeers.loopbackBuilder()
                .tcpCandidates(false)
                .eventListener(event -> {
                    if (event instanceof IceEvent.StateChanged(var state) && state == IceTransportState.CLOSED) {
                        dispatcher.set(Thread.currentThread());
                        try {
                            Thread.sleep(300);
                        } catch (InterruptedException exception) {
                            Thread.currentThread().interrupt();
                        }
                        delivered.set(true);
                    }
                })
                .build();
        agent.close();
        assertTrue(delivered.get(), "close returned before the listener took the change to CLOSED");
        assertFalse(dispatcher.get().isAlive(), "close returned with the dispatcher still running");
    }

    @Test
    @DisplayName("returns when the listener closes the agent")
    void closeFromListener() throws Exception {
        var returned = new AtomicBoolean();
        var agent = new AtomicReference<IceAgent>();
        agent.set(IceTestPeers.loopbackBuilder()
                .tcpCandidates(false)
                .eventListener(event -> {
                    if (event instanceof IceEvent.GatheringStateChanged(var state)
                            && state == IceGatheringState.COMPLETE) {
                        agent.get().close();
                        returned.set(true);
                    }
                })
                .build());
        agent.get().gather();
        var deadline = System.nanoTime() + 10_000_000_000L;
        while (!returned.get() && System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
        assertTrue(returned.get(), "a close from the listener did not return");
    }
}
