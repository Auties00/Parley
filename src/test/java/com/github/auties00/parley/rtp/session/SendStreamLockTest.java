package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.AbstractList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static com.github.auties00.parley.rtp.session.RtpSessionTest.EXTENSIONS;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.VIDEO_SSRC;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.patterned;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.video;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers how long a send stream holds the session lock: the receive path takes the same lock for every packet it
/// routes, so a frame being built must let it in between its packets.
@DisplayName("send stream locking")
class SendStreamLockTest {
    @Test
    @DisplayName("lets another thread take the session lock between the packets of a frame, and keeps the frame whole")
    void releasesBetweenPackets() throws Exception {
        var net = new TestNetwork();
        var session = net.session(net.left, 10).extensions(EXTENSIONS).build();
        var stream = session.createSendStream(video().fec(new FecConfig.Ulpfec(100, 101, 50)).build());
        var packets = 40;
        var acquired = new AtomicBoolean();
        // The payloads are read one at a time as the frame is built; halfway through, another thread, as the
        // transport reader would, must get the lock the stream builds under
        var payloads = new AbstractList<PacketizedPayload>() {
            @Override
            public PacketizedPayload get(int index) {
                if (index == packets / 2) {
                    var probe = Thread.ofVirtual().start(() -> {
                        try {
                            if (session.lock().tryLock(2, TimeUnit.SECONDS)) {
                                acquired.set(true);
                                session.lock().unlock();
                            }
                        } catch (InterruptedException exception) {
                            Thread.currentThread().interrupt();
                        }
                    });
                    try {
                        probe.join();
                    } catch (InterruptedException exception) {
                        throw new AssertionError(exception);
                    }
                }
                return new PacketizedPayload(patterned(index, 1000), index == packets - 1, java.util.Map.of());
            }

            @Override
            public int size() {
                return packets;
            }
        };
        stream.send(payloads, 3000, OutgoingPacketScheduler.Priority.VIDEO);
        assertTrue(acquired.get(), "the session lock was held across the whole frame");
        List<RtpPacket> sent = List.copyOf(net.left.sentRtp);
        var media = sent.stream().filter(packet -> packet.ssrc() == VIDEO_SSRC && packet.payloadType() == 100
                && (packet.payload().get(0) & 0x7F) == 96).toList();
        var repair = sent.stream().filter(packet -> packet.payloadType() == 100
                && (packet.payload().get(0) & 0x7F) == 101).toList();
        assertEquals(packets, media.size());
        assertTrue(!repair.isEmpty(), "the frame is protected");
        var first = sent.getFirst().sequence();
        for (var index = 0; index < sent.size(); index++) {
            assertEquals((first + index) & 0xFFFF, sent.get(index).sequence(), "media and repair numbered in turn");
        }
        assertTrue(sent.getLast().payloadType() == 100 && (sent.getLast().payload().get(0) & 0x7F) == 101,
                "the repair packets follow the frame");
        assertEquals(1, stream.statistics().framesSent());
    }
}
