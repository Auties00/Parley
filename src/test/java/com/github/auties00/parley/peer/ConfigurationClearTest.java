package com.github.auties00.parley.peer;

import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.PortRange;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

/// The optional settings a [Configuration#toBuilder()] copies go back to their defaults through the builder's
/// `clearX` methods, so a variant of a base configuration needs no rebuild of every other setting.
@DisplayName("configuration clear methods")
class ConfigurationClearTest {
    @Test
    @DisplayName("toBuilder().clearX().build() equals a builder that never set X")
    void clearRestoresDefaults() {
        var base = Configuration.builder()
                .bundlePolicy(BundlePolicy.MAX_BUNDLE)
                .networkStack(NetworkStack.system(Thread.ofVirtual().factory()))
                .networkPollInterval(Duration.ofSeconds(2))
                .portRange(new PortRange(40000, 40100))
                .build();
        var plain = Configuration.builder().bundlePolicy(BundlePolicy.MAX_BUNDLE).build();
        assertNotEquals(plain, base);
        var cleared = base.toBuilder().clearNetworkStack().clearNetworkPollInterval().clearPortRange().build();
        assertEquals(plain, cleared);
        assertEquals(Optional.empty(), cleared.networkStack());
        assertEquals(Optional.empty(), cleared.networkPollInterval());
        assertEquals(Optional.empty(), cleared.portRange());
    }

    @Test
    @DisplayName("each clear method resets only its own setting")
    void clearOne() {
        var range = new PortRange(40000, 40100);
        var base = Configuration.builder().networkPollInterval(Duration.ofSeconds(2)).portRange(range).build();
        var noPolling = base.toBuilder().clearNetworkPollInterval().build();
        assertEquals(Optional.empty(), noPolling.networkPollInterval());
        assertEquals(Optional.of(range), noPolling.portRange());
        var ephemeral = base.toBuilder().clearPortRange().build();
        assertEquals(Optional.of(Duration.ofSeconds(2)), ephemeral.networkPollInterval());
        assertEquals(Optional.empty(), ephemeral.portRange());
    }
}
