package com.github.auties00.parley.turn;

import com.github.auties00.parley.net.CountingRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Covers the roles of the threads a [TurnClient] connected with a runtime starts.
@DisplayName("TurnClient with a runtime")
class TurnClientRuntimeTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    @Test
    @Timeout(value = 30, unit = TimeUnit.SECONDS)
    @DisplayName("over UDP reads on the reader role and refreshes the allocation on the timer role")
    void udp() throws Exception {
        var counted = new CountingRuntime();
        try (var server = TestTurnServer.start();
             var client = TurnClient.connect(server.turnServer(TurnTransport.UDP), server.credentials(),
                     counted.runtime(), TIMEOUT)) {
            assertEquals(1, counted.count(ParleyThreadRole.READER));
            assertEquals(0, counted.count(ParleyThreadRole.TIMER));
            client.allocate(TurnAllocationOptions.IPV4, TIMEOUT);
            assertEquals(1, counted.count(ParleyThreadRole.TIMER));
            assertEquals(0, counted.count(ParleyThreadRole.WRITER));
        }
    }

    @Test
    @Timeout(value = 30, unit = TimeUnit.SECONDS)
    @DisplayName("over TCP writes on the writer role, with its stall watchdog on the timer role")
    void tcp() throws Exception {
        var counted = new CountingRuntime();
        try (var server = TestTurnServer.start();
             var _ = TurnClient.connect(server.turnServer(TurnTransport.TCP), server.credentials(),
                     counted.runtime(), TIMEOUT)) {
            assertEquals(1, counted.count(ParleyThreadRole.READER));
            assertEquals(1, counted.count(ParleyThreadRole.WRITER));
            assertEquals(1, counted.count(ParleyThreadRole.TIMER));
        }
    }
}
