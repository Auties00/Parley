package com.github.auties00.parley.stun;

import com.github.auties00.parley.ice.IceAgent;
import com.github.auties00.parley.ice.IceParameters;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The keys an ICE agent stops using drop their keyed HMAC state when it stops, not only when it closes.
@DisplayName("STUN key lifecycle")
class StunKeyLifecycleTest {
    /// {@return the key `agent` signs and verifies `parameters` with}, through its private `keyOf`
    private static StunKey keyOf(IceAgent agent, IceParameters parameters) throws ReflectiveOperationException {
        Method method = IceAgent.class.getDeclaredMethod("keyOf", IceParameters.class);
        method.setAccessible(true);
        return (StunKey) method.invoke(agent, parameters);
    }

    @Test
    @DisplayName("an ICE restart forgets the local key it replaced")
    void restartForgetsReplacedKey() throws Exception {
        var old = IceParameters.generate();
        try (var agent = IceAgent.builder().localParameters(old).build()) {
            var key = keyOf(agent, old);
            StunMessage.request(StunMethod.BINDING, java.util.List.of()).encode(key, StunIntegrity.HMAC_SHA1, false);
            assertTrue(key.holdsMacState());
            agent.restart(IceParameters.generate());
            assertFalse(key.holdsMacState(), "the replaced password kept its HMAC state");
            assertFalse(StunKeyProbe.keysOf(agent).contains(key), "the agent still holds the replaced key");
        }
    }

    @Test
    @DisplayName("new remote parameters forget the remote key they replaced")
    void newRemoteForgetsReplacedKey() throws Exception {
        var oldRemote = IceParameters.generate();
        try (var agent = IceAgent.builder().build()) {
            agent.setRemoteParameters(oldRemote);
            var key = agent.remoteCredentials().orElseThrow().integrityKey();
            StunMessage.request(StunMethod.BINDING, java.util.List.of()).encode(key, StunIntegrity.HMAC_SHA1, false);
            assertTrue(key.holdsMacState());
            agent.setRemoteParameters(IceParameters.generate());
            assertFalse(key.holdsMacState(), "the replaced remote password kept its HMAC state");
        }
    }
}
