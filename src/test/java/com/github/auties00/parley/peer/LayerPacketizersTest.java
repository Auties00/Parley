package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.payload.PacketizerConfig;
import com.github.auties00.parley.payload.PayloadFormat;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.management.ManagementFactory;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the packetizers of a send pipeline's layers: one per layer and payload type, looked up per frame without
/// allocating.
@DisplayName("layer packetizers")
class LayerPacketizersTest {
    @Test
    @DisplayName("creates one packetizer per layer and payload type and reuses it")
    void reuse() {
        var created = new AtomicInteger();
        var layers = new LayerPacketizers(Set.of("", "h"), codec -> {
            created.incrementAndGet();
            return PayloadFormat.of(codec).packetizer(PacketizerConfig.defaults());
        }, Map.of());
        var first = layers.packetizerOf("h", 96, Codec.vp8());
        assertSame(first, layers.packetizerOf("h", 96, Codec.vp8()));
        assertNotSame(first, layers.packetizerOf("", 96, Codec.vp8()));
        assertNotSame(first, layers.packetizerOf("h", 98, Codec.vp9()));
        assertEquals(3, created.get());
    }

    @Test
    @DisplayName("looks a packetizer up without allocating")
    void allocationFree() {
        var layers = new LayerPacketizers(Set.of("h", "m", "l"),
                codec -> PayloadFormat.of(codec).packetizer(PacketizerConfig.defaults()), Map.of());
        var vp8 = Codec.vp8();
        var threads = (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();
        var id = Thread.currentThread().threadId();
        for (var warm = 0; warm < 200_000; warm++) {
            layers.packetizerOf("m", 96, vp8);
        }
        var before = threads.getThreadAllocatedBytes(id);
        for (var round = 0; round < 1_000_000; round++) {
            layers.packetizerOf("m", 96, vp8);
        }
        var allocated = threads.getThreadAllocatedBytes(id) - before;
        // The string key it replaced took about 100 bytes per lookup, 100 MB here
        assertTrue(allocated < 1_000_000, "allocated " + allocated + " bytes in a million lookups");
    }
}
