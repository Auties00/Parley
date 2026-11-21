package com.github.auties00.parley.stun;

import java.util.List;
import java.util.Map;

/// Lets the tests of other packages see the keyed HMAC state of a key, and the keys an ICE agent holds.
public final class StunKeyProbe {
    private StunKeyProbe() {
    }

    /// {@return whether `key` holds a keyed HMAC state}
    public static boolean holdsMacState(StunKey key) {
        return key.holdsMacState();
    }

    /// {@return the integrity keys `owner` (an ICE agent) holds in its private `keys` map}
    @SuppressWarnings("unchecked")
    public static List<StunKey> keysOf(Object owner) {
        try {
            var field = owner.getClass().getDeclaredField("keys");
            field.setAccessible(true);
            return List.copyOf(((Map<String, StunKey>) field.get(owner)).values());
        } catch (ReflectiveOperationException exception) {
            throw new AssertionError(exception);
        }
    }
}
