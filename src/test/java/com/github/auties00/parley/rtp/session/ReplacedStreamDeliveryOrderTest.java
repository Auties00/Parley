package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacketWriter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// A receive stream calls its packet receiver "one call at a time and in the order the stream released the packets,
/// whichever thread released them", and [RtpSession#replaceReceiveStream(RtpReceiveStream, ReceiveStreamConfig)]
/// makes the new stream continue the old one, keep delivering to its receivers and take over the packets it holds,
/// "so the source keeps one RTP stream". A packet the new stream releases must therefore not reach the receiver
/// while the old stream is still handing it the packets it released before the replacement, nor overtake them.
@DisplayName("delivery order across a receive stream replacement")
class ReplacedStreamDeliveryOrderTest {
    private static ByteBuffer rtp(int sequence) {
        return RtpPacketWriter.into(ByteBuffer.allocate(64)).payloadType(96).sequence(sequence)
                .timestamp(3000L * sequence).ssrc(500).payload(ByteBuffer.wrap(new byte[]{1, 2})).finish();
    }

    @Test
    @DisplayName("the new stream's packets wait for the old stream's released ones")
    void orderedAndSerialized() throws Exception {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).build();
        var config = ReceiveStreamConfig.builder(96, 90_000).ssrc(500).reorderDelay(Duration.ofMillis(50)).build();
        var order = Collections.synchronizedList(new ArrayList<Integer>());
        var active = new AtomicInteger();
        var maxActive = new AtomicInteger();
        var inside = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        var old = session.createReceiveStream(config, packet -> {
            maxActive.accumulateAndGet(active.incrementAndGet(), Math::max);
            order.add(packet.sequence());
            if (packet.sequence() == 6) {
                // the receiver takes its time with the first packet the reorder delay released
                inside.countDown();
                try {
                    release.await(10, TimeUnit.SECONDS);
                } catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                }
            }
            active.decrementAndGet();
        }, sequence -> {
        });
        for (var sequence = 1; sequence <= 4; sequence++) {
            net.right.rtpReceiver.receive(rtp(sequence), net.clock.nanos());
        }
        // 5 is lost: 6 and 7 are held for the reorder delay, which the timer thread then releases
        net.right.rtpReceiver.receive(rtp(6), net.clock.nanos());
        net.right.rtpReceiver.receive(rtp(7), net.clock.nanos());
        net.clock.advanceMillis(60);
        var timer = Thread.ofPlatform().start(session::tick);
        if (!inside.await(10, TimeUnit.SECONDS)) {
            throw new AssertionError("the timer did not release the held packets");
        }
        session.replaceReceiveStream(old, config);
        var reader = Thread.ofPlatform().start(() -> net.right.rtpReceiver.receive(rtp(8), net.clock.nanos()));
        reader.join(1_000);
        release.countDown();
        timer.join(10_000);
        reader.join(10_000);
        assertEquals(List.of(1, 2, 3, 4, 6, 7, 8), List.copyOf(order),
                "order the receiver saw the packets in (max concurrent calls " + maxActive.get() + ")");
        assertEquals(1, maxActive.get(), "concurrent calls of the packet receiver");
    }
}
