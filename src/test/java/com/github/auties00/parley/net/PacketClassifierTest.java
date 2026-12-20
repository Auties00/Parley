package com.github.auties00.parley.net;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.ByteBuffer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("PacketClassifier")
class PacketClassifierTest {
    @Nested
    @DisplayName("RFC 7983")
    class Rfc7983 {
        @ParameterizedTest(name = "first byte {0} is class {1}")
        @CsvSource({
                "0, 0", "3, 0", "4, -1", "15, -1", "16, 1", "19, 1", "20, 2", "63, 2", "64, 3", "79, 3", "80, -1",
                "127, -1", "128, 4", "191, 4", "192, -1", "255, -1"
        })
        @DisplayName("maps the boundaries of every range")
        void boundaries(int firstByte, int classId) {
            assertEquals(classId, PacketClassifier.RFC7983.classify(firstByte));
            assertEquals(classId, PacketClassifier.RFC7983.classify((byte) firstByte));
        }

        @Test
        @DisplayName("classifies an empty packet as unmatched")
        void empty() {
            assertEquals(PacketClassifier.UNMATCHED, PacketClassifier.RFC7983.classify(ByteBuffer.allocate(0)));
            assertEquals(PacketClassifier.UNMATCHED,
                    PacketClassifier.RFC7983.classify(ByteBuffer.allocate(4), 2, 0));
        }

        @Test
        @DisplayName("reads the first byte at the position, or at the absolute offset, without moving the buffer")
        void positions() {
            var buffer = ByteBuffer.wrap(new byte[]{0x01, (byte) 0x80, 0x17});
            buffer.position(1);
            assertEquals(PacketClassifier.RTP_RTCP, PacketClassifier.RFC7983.classify(buffer));
            assertEquals(PacketClassifier.DTLS, PacketClassifier.RFC7983.classify(buffer, 2, 1));
            assertEquals(PacketClassifier.STUN, PacketClassifier.RFC7983.classify(buffer, 0, 3));
            assertEquals(1, buffer.position());
            assertEquals(4, PacketClassifier.RFC7983.maxClassId());
        }
    }

    @Nested
    @DisplayName("builder")
    class Builders {
        @Test
        @DisplayName("adds a custom class over a base, leaving the base unchanged")
        void custom() {
            var control = PacketClassifier.CUSTOM_BASE;
            var classifier = PacketClassifier.builder(PacketClassifier.RFC7983).route(0x09, 0x09, control).build();
            assertEquals(control, classifier.classify(0x09));
            assertEquals(PacketClassifier.UNMATCHED, classifier.classify(0x08));
            assertEquals(PacketClassifier.RTP_RTCP, classifier.classify(0x80));
            assertEquals(PacketClassifier.UNMATCHED, PacketClassifier.RFC7983.classify(0x09));
            assertEquals(control, classifier.maxClassId());
            assertTrue(classifier.hasClass(control));
            assertFalse(PacketClassifier.RFC7983.hasClass(control));
        }

        @Test
        @DisplayName("lets a later range replace an earlier one and unroutes ranges")
        void overrides() {
            var classifier = PacketClassifier.builder(PacketClassifier.RFC7983)
                    .route(0, 3, PacketClassifier.CUSTOM_BASE + 1)
                    .unroute(128, 191)
                    .build();
            assertEquals(PacketClassifier.CUSTOM_BASE + 1, classifier.classify(2));
            assertEquals(PacketClassifier.UNMATCHED, classifier.classify(0x90));
            assertFalse(classifier.hasClass(PacketClassifier.STUN));
        }

        @Test
        @DisplayName("refuses reserved class ids and ranges out of bounds")
        void refuses() {
            var builder = PacketClassifier.builder();
            assertThrows(IllegalArgumentException.class, () -> builder.route(0, 0, 5));
            assertThrows(IllegalArgumentException.class, () -> builder.route(0, 0, PacketClassifier.CUSTOM_BASE - 1));
            assertThrows(IllegalArgumentException.class, () -> builder.route(0, 0, PacketClassifier.MAX_CLASS + 1));
            assertThrows(IllegalArgumentException.class, () -> builder.route(0, 0, PacketClassifier.UNMATCHED));
            assertThrows(IllegalArgumentException.class, () -> builder.route(-1, 0, PacketClassifier.STUN));
            assertThrows(IllegalArgumentException.class, () -> builder.route(10, 9, PacketClassifier.STUN));
            assertThrows(IllegalArgumentException.class, () -> builder.unroute(0, 256));
        }

        @Test
        @DisplayName("builds classifiers equal by their table and independent of later builder changes")
        void equality() {
            var builder = PacketClassifier.builder(PacketClassifier.RFC7983);
            var first = builder.build();
            assertEquals(PacketClassifier.RFC7983, first);
            assertEquals(PacketClassifier.RFC7983.hashCode(), first.hashCode());
            builder.route(0x09, 0x09, PacketClassifier.CUSTOM_BASE);
            assertEquals(PacketClassifier.RFC7983, first);
            assertNotEquals(first, builder.build());
            assertEquals("PacketClassifier[0-3=0, 16-19=1, 20-63=2, 64-79=3, 128-191=4]",
                    PacketClassifier.RFC7983.toString());
        }
    }
}
