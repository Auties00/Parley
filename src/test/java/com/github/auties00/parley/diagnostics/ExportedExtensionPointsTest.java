package com.github.auties00.parley.diagnostics;

import com.github.auties00.parley.framing.FrameWriter;
import com.github.auties00.parley.net.OwnedPacketReceiver;
import com.github.auties00.parley.net.PacketArrivalSink;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.module.ModuleDescriptor;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The packages exported for code of the application's own (the stream writer, the diagnostic context, multicast DNS,
/// the receivers moved into `net`) and the ones that stay internal.
@DisplayName("exported extension points")
class ExportedExtensionPointsTest {
    @Test
    @DisplayName("exports framing, diagnostics, mdns and net, and keeps the collectors, kernels and JFR facade internal")
    void exports() {
        var descriptor = FrameWriter.class.getModule().getDescriptor();
        if (descriptor == null) {
            // the tests run on the class path, where there is no descriptor to check
            return;
        }
        var exported = new TreeSet<String>();
        for (var export : descriptor.exports()) {
            if (!export.isQualified()) {
                exported.add(export.source());
            }
        }
        assertTrue(exported.containsAll(Set.of("com.github.auties00.parley.framing",
                "com.github.auties00.parley.diagnostics", "com.github.auties00.parley.mdns",
                "com.github.auties00.parley.net")), exported.toString());
        for (var internal : Set.of("com.github.auties00.parley.collect", "com.github.auties00.parley.bytes",
                "com.github.auties00.parley.jfr", "com.github.auties00.parley.timeout")) {
            assertTrue(!exported.contains(internal), internal + " is exported");
        }
        assertEquals("com.github.auties00.parley.net", OwnedPacketReceiver.class.getPackageName());
        assertEquals("com.github.auties00.parley.net", PacketArrivalSink.class.getPackageName());
        assertTrue(descriptor.modifiers().isEmpty() || !descriptor.modifiers().contains(ModuleDescriptor.Modifier.OPEN));
    }
}
