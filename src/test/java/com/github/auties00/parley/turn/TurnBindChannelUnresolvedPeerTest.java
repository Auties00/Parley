package com.github.auties00.parley.turn;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkStack;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetSocketAddress;
import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertThrows;

/// [TurnAllocation#bindChannel(InetSocketAddress,Duration)] with an unresolved peer: it is refused before any state
/// is touched, so no ChannelBind is left in flight for the peer and a later bind fails the same way at once.
@DisplayName("TURN ChannelBind of an unresolved peer")
@Timeout(30)
class TurnBindChannelUnresolvedPeerTest {
    @Test
    @DisplayName("is refused up front and leaves no ChannelBind in flight behind")
    void noPendingLeft() throws Exception {
        try (var server = TestTurnServer.start()) {
            var stack = NetworkStack.system(Thread.ofVirtual().factory());
            try (var client = TurnClient.connect(server.turnServer(TurnTransport.UDP), server.credentials(), stack,
                    MonotonicClock.system(), Duration.ofSeconds(5))) {
                var allocation = client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(5));
                var unresolved = InetSocketAddress.createUnresolved("peer.invalid", 5000);
                assertThrows(IllegalArgumentException.class, () -> allocation.bindChannel(unresolved, Duration.ofSeconds(5)));
                // a phantom in-flight ChannelBind would make this call wait its whole timeout, then throw IOException
                assertThrows(IllegalArgumentException.class, () -> allocation.bindChannel(unresolved, Duration.ofSeconds(5)));
            }
        }
    }
}
