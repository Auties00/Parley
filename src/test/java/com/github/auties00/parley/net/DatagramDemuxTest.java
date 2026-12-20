package com.github.auties00.parley.net;

import com.github.auties00.parley.bytes.OwnedPacketReceiver;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the routing of [DatagramDemux] over a transport the test drives by hand: each datagram the fake lower
/// transport is given goes to the receiver installed on it, on the test's thread.
@DisplayName("DatagramDemux")
class DatagramDemuxTest {
    private static final int CONTROL = PacketClassifier.CUSTOM_BASE;
    private static final PacketClassifier CLASSIFIER = PacketClassifier.builder(PacketClassifier.RFC7983)
            .route(0x09, 0x09, CONTROL)
            .build();

    /// A lower transport that records what is sent and delivers what the test pushes.
    static final class FakeTransport implements DatagramTransport {
        final List<byte[]> sent = new ArrayList<>();
        PacketReceiver receiver;
        boolean closed;

        void push(byte... datagram) {
            receiver.receive(ByteBuffer.wrap(datagram), 7);
        }

        @Override
        public void send(ByteBuffer datagram) {
            var bytes = new byte[datagram.remaining()];
            datagram.get(bytes);
            sent.add(bytes);
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
            this.receiver = receiver;
        }

        @Override
        public int maxDatagramSize() {
            return 1180;
        }

        @Override
        public void close() {
            closed = true;
        }
    }

    private static PacketReceiver collect(List<Integer> into) {
        return (packet, arrival) -> {
            assertEquals(7, arrival);
            into.add(packet.get(packet.position()) & 0xFF);
        };
    }

    @Test
    @DisplayName("hands each datagram to the route of its class only")
    void routes() {
        var lower = new FakeTransport();
        var demux = DatagramDemux.over(lower, CLASSIFIER);
        var media = new ArrayList<Integer>();
        var stun = new ArrayList<Integer>();
        var control = new ArrayList<Integer>();
        demux.route(PacketClassifier.RTP_RTCP).setReceiver(collect(media));
        demux.route(PacketClassifier.STUN).setReceiver(collect(stun));
        demux.route(CONTROL).setReceiver(collect(control));
        lower.push((byte) 0x80, (byte) 0);
        lower.push((byte) 0x01, (byte) 0);
        lower.push((byte) 0x09, (byte) 0);
        lower.push((byte) 0x90, (byte) 0);
        assertEquals(List.of(0x80, 0x90), media);
        assertEquals(List.of(0x01), stun);
        assertEquals(List.of(0x09), control);
        assertSame(demux.route(CONTROL), demux.route(CONTROL));
        assertSame(CLASSIFIER, demux.classifier());
    }

    @Test
    @DisplayName("drops and counts unmatched datagrams until an unmatched receiver is set")
    void unmatched() {
        var lower = new FakeTransport();
        var demux = DatagramDemux.over(lower, CLASSIFIER);
        lower.push((byte) 0xF0);
        lower.receiver.receive(ByteBuffer.allocate(0), 7);
        assertEquals(2, demux.unmatchedPackets());
        var other = new ArrayList<Integer>();
        demux.setUnmatchedReceiver(collect(other));
        lower.push((byte) 0xF1);
        assertEquals(List.of(0xF1), other);
        assertEquals(2, demux.unmatchedPackets());
    }

    @Test
    @DisplayName("drops and counts the datagrams of a route without a receiver or closed")
    void dropped() {
        var lower = new FakeTransport();
        var demux = DatagramDemux.over(lower, CLASSIFIER);
        lower.push((byte) 0x80);
        assertEquals(1, demux.droppedPackets());
        var media = new ArrayList<Integer>();
        var route = demux.route(PacketClassifier.RTP_RTCP);
        route.setReceiver(collect(media));
        route.close();
        lower.push((byte) 0x80);
        assertEquals(2, demux.droppedPackets());
        assertTrue(media.isEmpty());
        route.setReceiver(collect(media));
        lower.push((byte) 0x80);
        assertTrue(media.isEmpty(), "a closed route takes no receiver");
        assertTrue(!lower.closed, "closing a route leaves the transport open");
    }

    @Test
    @DisplayName("keeps no receiver on a route closed while the receiver is being set")
    void closeRacesSetReceiver() throws Exception {
        for (var round = 0; round < 2_000; round++) {
            var lower = new FakeTransport();
            var demux = DatagramDemux.over(lower, CLASSIFIER);
            var route = demux.route(PacketClassifier.RTP_RTCP);
            var media = new ArrayList<Integer>();
            var start = new java.util.concurrent.CountDownLatch(1);
            var setter = Thread.ofPlatform().start(() -> {
                awaitQuietly(start);
                route.setReceiver(collect(media));
            });
            var closer = Thread.ofPlatform().start(() -> {
                awaitQuietly(start);
                route.close();
            });
            start.countDown();
            setter.join();
            closer.join();
            lower.push((byte) 0x80);
            assertTrue(media.isEmpty(), "round " + round + ": a closed route delivered");
        }
    }

    @Test
    @DisplayName("drops unmatched datagrams once closed, even with an unmatched receiver")
    void unmatchedAfterClose() {
        var lower = new FakeTransport();
        var demux = DatagramDemux.over(lower, CLASSIFIER);
        var other = new ArrayList<Integer>();
        demux.setUnmatchedReceiver(collect(other));
        demux.close();
        lower.push((byte) 0xF0);
        assertTrue(other.isEmpty());
        assertEquals(1, demux.droppedPackets());
    }

    private static void awaitQuietly(java.util.concurrent.CountDownLatch latch) {
        try {
            latch.await();
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
        }
    }

    @Test
    @DisplayName("sends through the lower transport, refusing once the route is closed")
    void sends() throws IOException {
        var lower = new FakeTransport();
        var demux = DatagramDemux.over(lower, CLASSIFIER);
        var route = demux.route(CONTROL);
        route.send(ByteBuffer.wrap(new byte[]{9, 1, 2}));
        assertEquals(1, lower.sent.size());
        assertEquals(1180, route.maxDatagramSize());
        route.close();
        assertThrows(ClosedChannelException.class, () -> route.send(ByteBuffer.wrap(new byte[]{9})));
    }

    @Test
    @DisplayName("refuses a class the classifier never yields")
    void unknownClass() {
        var demux = DatagramDemux.over(new FakeTransport(), PacketClassifier.RFC7983);
        assertThrows(IllegalArgumentException.class, () -> demux.route(CONTROL));
        assertThrows(IllegalArgumentException.class, () -> demux.route(PacketClassifier.UNMATCHED));
    }

    @Test
    @DisplayName("passes a handed-over buffer on to a receiver that takes ownership")
    void ownership() {
        var lower = new FakeTransport();
        var demux = DatagramDemux.over(lower, CLASSIFIER);
        var owned = new ArrayList<ByteBuffer>();
        demux.route(PacketClassifier.RTP_RTCP).setReceiver(new OwnedPacketReceiver() {
            @Override
            public void receiveOwned(ByteBuffer packet, long arrivalNanos) {
                owned.add(packet);
            }

            @Override
            public void receive(ByteBuffer packet, long arrivalNanos) {
                throw new AssertionError("a handed-over buffer is passed on as handed over");
            }
        });
        var buffer = ByteBuffer.wrap(new byte[]{(byte) 0x80});
        ((OwnedPacketReceiver) lower.receiver).receiveOwned(buffer, 1);
        assertSame(buffer, owned.getFirst());
    }

    @Test
    @DisplayName("isolates a receiver that throws and closes the lower transport with the demultiplexer")
    void failuresAndClose() {
        var lower = new FakeTransport();
        var demux = DatagramDemux.over(lower, CLASSIFIER);
        demux.route(PacketClassifier.RTP_RTCP).setReceiver((_, _) -> {
            throw new IllegalStateException("boom");
        });
        lower.push((byte) 0x80);
        demux.close();
        assertTrue(lower.closed);
        lower.push((byte) 0x80);
        assertEquals(1, demux.droppedPackets());
    }
}
