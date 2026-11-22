package com.github.auties00.parley.turn;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkStack;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// `LIFETIME` carries whole seconds and a zero one in a Refresh deletes the allocation (RFC 8656 section 7.2), so a
/// sub-second requested lifetime must never be sent as zero, and one beyond the attribute's range is refused up front.
@DisplayName("TURN allocation lifetimes outside whole seconds")
@Timeout(30)
class TurnSubSecondLifetimeRefreshDeletesTest {
    @Test
    @DisplayName("refreshing keeps the allocation instead of deleting it")
    void refreshKeepsAllocation() throws Exception {
        try (var server = TestTurnServer.start()) {
            // the server grants two seconds, so the client refreshes after about one
            server.grantLifetime(Duration.ofSeconds(2));
            var stack = NetworkStack.system(Thread.ofVirtual().factory());
            try (var client = TurnClient.connect(server.turnServer(TurnTransport.UDP), server.credentials(), stack,
                    MonotonicClock.system(), Duration.ofSeconds(5))) {
                var allocation = client.allocate(TurnAllocationOptions.IPV4.withLifetime(Duration.ofMillis(500)),
                        Duration.ofSeconds(5));
                Thread.sleep(2_500);
                assertEquals(0, server.deallocations(), "a refresh deleted the allocation on the server");
                assertTrue(allocation.isActive(), "the allocation is no longer active after its refresh");
            }
        }
    }

    @Test
    @DisplayName("raises a sub-second lifetime to one second")
    void subSecondRaised() {
        assertEquals(Duration.ofSeconds(1),
                TurnAllocationOptions.IPV4.withLifetime(Duration.ofMillis(500)).lifetime().orElseThrow());
    }

    @Test
    @DisplayName("refuses a lifetime longer than 2^32 - 1 seconds")
    void overRangeRefused() {
        assertThrows(IllegalArgumentException.class,
                () -> TurnAllocationOptions.IPV4.withLifetime(Duration.ofSeconds(0x1_0000_0000L)));
    }
}
