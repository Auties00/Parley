package com.github.auties00.parley.turn;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkStack;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.URI;
import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;

/// A `turns:` URI whose host is a fully qualified name with its trailing dot (`turn.example.org.`) is accepted by
/// [TurnServer#parse(URI)], so connecting to it must work: the TLS server name sent in SNI (RFC 6066 section 3, which
/// carries the name without a trailing dot) and the certificate check must not refuse the dotted form.
@DisplayName("turns: server named with a trailing dot")
@Timeout(30)
class TurnTlsTrailingDotHostTest {
    @Test
    @DisplayName("a turns: URI with an absolute host name allocates over TLS")
    void allocates() throws Exception {
        try (var server = TestTurnServer.start()) {
            var stack = NetworkStack.system(Thread.ofVirtual().factory(), TestCertificates.clientContext());
            // localhost. names the same host as localhost, which the test certificate is issued for
            var turn = TurnServer.parse(URI.create("turns:localhost.:" + server.tlsAddress().getPort() + "?transport=tcp"));
            assertDoesNotThrow(() -> {
                try (var client = TurnClient.connect(turn, server.credentials(), stack, MonotonicClock.system(),
                        Duration.ofSeconds(5))) {
                    client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(5));
                }
            });
        }
    }
}
