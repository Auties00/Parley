package com.github.auties00.parley.payload;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.nio.ByteBuffer;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// Covers the value semantics of [PacketizedPayload]: every accessor hands out its own view, so reading one changes
/// neither the payload nor its equality.
@DisplayName("Packetized payload")
class PacketizedPayloadTest {
    private static final URI LEVEL = URI.create("urn:ietf:params:rtp-hdrext:ssrc-audio-level");
    private static final URI DESCRIPTOR = URI.create(
            "https://aomediacodec.github.io/av1-rtp-spec/#dependency-descriptor-rtp-header-extension");

    private static PacketizedPayload payload(Map<URI, ByteBuffer> extensions) {
        return new PacketizedPayload(ByteBuffer.wrap(new byte[]{1, 2, 3}), false, extensions);
    }

    @Test
    @DisplayName("hands out a new view of each extension value, so a reader leaves the value and equality as they were")
    void extensionViews() {
        var extensions = Map.of(LEVEL, ByteBuffer.wrap(new byte[]{(byte) 0x9e}),
                DESCRIPTOR, ByteBuffer.wrap(new byte[]{1, 2, 3, 4}));
        var payload = payload(extensions);
        var copy = payload(extensions);
        assertEquals(copy, payload);
        for (var value : payload.extensions().values()) {
            value.position(value.limit());
        }
        assertEquals(1, payload.extensions().get(LEVEL).remaining());
        assertEquals(4, payload.extensions().get(DESCRIPTOR).remaining());
        assertEquals((byte) 0x9e, payload.extensions().get(LEVEL).get());
        assertEquals(copy, payload);
        assertEquals(copy.hashCode(), payload.hashCode());
    }

    @Test
    @DisplayName("keeps a single extension value whole after a reader consumes it")
    void singleExtensionView() {
        var payload = payload(Map.of(LEVEL, ByteBuffer.wrap(new byte[]{(byte) 0x9e})));
        payload.extensions().get(LEVEL).get();
        assertEquals(1, payload.extensions().get(LEVEL).remaining());
    }

    @Test
    @DisplayName("returns an unmodifiable map of read-only values")
    void unmodifiable() {
        var payload = payload(Map.of(LEVEL, ByteBuffer.wrap(new byte[]{1})));
        assertThrows(UnsupportedOperationException.class, () -> payload.extensions().put(DESCRIPTOR,
                ByteBuffer.allocate(1)));
        assertThrows(java.nio.ReadOnlyBufferException.class, () -> payload.extensions().get(LEVEL).put(0, (byte) 2));
        var two = payload(Map.of(LEVEL, ByteBuffer.wrap(new byte[]{1}), DESCRIPTOR, ByteBuffer.wrap(new byte[]{2})));
        assertThrows(UnsupportedOperationException.class, () -> two.extensions().remove(LEVEL));
    }
}
