package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.IdentityHashMap;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Covers how the transport backend splits the target bitrates of several transports.
@DisplayName("bitrate allocation per transport")
class TransportAllocationTest {
    @Test
    @DisplayName("gives each transport an allocator of its own, so one transport's allocation keeps the other's hysteresis")
    void allocatorPerTransport() {
        try (var pc = PeerConnection.create(Configuration.builder().bundlePolicy(BundlePolicy.MAX_COMPAT).build())) {
            pc.addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            pc.addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.SENDRECV));
            pc.setLocalDescription();
            var allocators = ((TransportBackend) pc.backend()).allocators();
            assertEquals(2, allocators.size(), "transports: " + allocators.keySet());
            var distinct = new IdentityHashMap<Object, Boolean>();
            allocators.values().forEach(allocator -> distinct.put(allocator, true));
            assertEquals(2, distinct.size(), "one allocator per transport");
        }
    }
}
