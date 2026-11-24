package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.dtls.MemoryLink;
import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.sdp.SdesCrypto;
import com.github.auties00.parley.transport.SrtpTransport;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import static com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.VIDEO;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.VIDEO_SSRC;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.payload;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.video;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.videoReceiver;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers a receive stream replaced for a renegotiation that keeps its source: the new stream continues the old
/// one's counters and sequence state, takes its route and delivers every packet it counts, and the old one receives
/// nothing more.
@DisplayName("receive stream replacement")
class ReceiveStreamReplacementTest {
    /// Sends `count` single-packet frames from `stream`, starting at frame `first`, and delivers each.
    private static void send(RtpSessionTest.Pair pair, RtpSendStream stream, int first, int count)
            throws Exception {
        for (var frame = first; frame < first + count; frame++) {
            stream.send(List.of(PacketizedPayload.of(payload(frame), true)), frame * 3000L, VIDEO,
                    RtpSendStream.FrameInfo.ofKeyFrame(640, 360), 96);
            pair.net.deliver();
        }
    }

    @Test
    @DisplayName("continues the counters and the SSRC of the stream it replaces")
    void continues() throws Exception {
        var pair = new RtpSessionTest.Pair();
        var old = pair.receive(videoReceiver().build());
        var sender = pair.left.createSendStream(video().build());
        send(pair, sender, 0, 5);
        var before = old.statistics();
        assertEquals(5, before.packetsReceived());
        var received = new ArrayList<Integer>();
        var replacement = pair.right.replaceReceiveStream(old, videoReceiver().payloadType(98, 90_000)
                .feedback(Set.of(FeedbackMechanism.NACK)).build());
        replacement.setPacketReceiver(packet -> received.add(packet.sequence()));
        send(pair, sender, 5, 5);
        var after = replacement.statistics();
        assertEquals(before.ssrc(), after.ssrc());
        assertEquals(VIDEO_SSRC, after.ssrc().orElseThrow());
        assertEquals(10, after.packetsReceived(), "the counters keep counting");
        assertTrue(after.bytesReceived() > before.bytesReceived());
        assertEquals(0, after.packetsLost(), "the sequence state carries over, so nothing reads as lost");
        assertEquals(5, received.size(), "the replacement takes the route");
        assertEquals(5, pair.received.size(), "the replaced stream delivers nothing more");
        assertEquals(List.of(replacement), pair.right.receiveStreams());
    }

    @Test
    @DisplayName("keeps delivering to the receivers of the stream it replaces until new ones are set")
    void keepsReceivers() throws Exception {
        var pair = new RtpSessionTest.Pair();
        var old = pair.receive(videoReceiver().build());
        var sender = pair.left.createSendStream(video().build());
        send(pair, sender, 0, 5);
        var replacement = pair.right.replaceReceiveStream(old, videoReceiver().payloadType(98, 90_000).build());
        // The replacement discarded these five, while counting them received
        send(pair, sender, 5, 5);
        assertEquals(10, replacement.statistics().packetsReceived());
        assertEquals(10, pair.received.size(), "the packets after the replacement reached no receiver");
    }

    @Test
    @DisplayName("delivers the first packet routed to a stream created or replaced with its receivers")
    void receiversFromTheStart() throws Exception {
        var pair = new RtpSessionTest.Pair();
        var first = new ArrayList<Integer>();
        var old = pair.right.createReceiveStream(videoReceiver().build(), packet -> first.add(packet.sequence()),
                _ -> {
                });
        var sender = pair.left.createSendStream(video().build());
        send(pair, sender, 0, 3);
        assertEquals(3, first.size(), "the created stream's receiver missed packets");
        var second = new ArrayList<Integer>();
        var replacement = pair.right.replaceReceiveStream(old, videoReceiver().payloadType(98, 90_000).build(),
                packet -> second.add(packet.sequence()), _ -> {
                });
        send(pair, sender, 3, 3);
        assertEquals(3, first.size(), "the replaced stream's receiver took packets after the replacement");
        assertEquals(3, second.size(), "the replacement's receiver missed packets");
        assertEquals(6, replacement.statistics().packetsReceived());
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("delivers every packet it counts while it is replaced again and again under traffic")
    void replacedUnderTraffic() throws Exception {
        // seed: the key material is irrelevant
        var random = new Random(7);
        var leftKey = new byte[30];
        var rightKey = new byte[30];
        random.nextBytes(leftKey);
        random.nextBytes(rightKey);
        var leftCrypto = new SdesCrypto(1, SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, leftKey);
        var rightCrypto = new SdesCrypto(1, SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, rightKey);
        try (var link = new MemoryLink()) {
            var left = SrtpTransport.sdes(link.left, leftCrypto, rightCrypto);
            var right = SrtpTransport.sdes(link.right, rightCrypto, leftCrypto);
            try (var session = RtpSession.builder(right).manualTimers().localSsrc(20).build()) {
                var configs = List.of(ReceiveStreamConfig.builder(96, 90_000).ssrc(VIDEO_SSRC).build(),
                        ReceiveStreamConfig.builder(97, 90_000).payloadType(96, 90_000).ssrc(VIDEO_SSRC).build());
                var delivered = new AtomicLong();
                var stream = session.createReceiveStream(configs.getFirst(), _ -> delivered.incrementAndGet(), _ -> {
                });
                var stop = new AtomicBoolean();
                var sent = new AtomicLong();
                var injector = Thread.ofPlatform().start(() -> {
                    var buffer = ByteBuffer.allocate(200);
                    for (var sequence = 0; !stop.get(); sequence++) {
                        var packet = RtpPacketWriter.into(buffer.clear()).payloadType(96).sequence(sequence & 0xFFFF)
                                .timestamp(sequence * 10L).ssrc(VIDEO_SSRC).payload(ByteBuffer.wrap(new byte[20]))
                                .finish();
                        try {
                            left.sendRtp(packet);
                        } catch (IOException exception) {
                            throw new UncheckedIOException(exception);
                        }
                        sent.incrementAndGet();
                        // Bounds the link's queue, so the replacements meet packets in flight
                        while (sent.get() - delivered.get() > 64 && !stop.get()) {
                            Thread.onSpinWait();
                        }
                    }
                });
                while (sent.get() < 2_000) {
                    Thread.onSpinWait();
                }
                // Replacing then setting the receiver lost 151 of 35,920 packets over 2,000 replacements
                for (var index = 0; index < 2_000; index++) {
                    stream = session.replaceReceiveStream(stream, configs.get((index + 1) & 1),
                            _ -> delivered.incrementAndGet(), _ -> {
                            });
                }
                stop.set(true);
                injector.join();
                var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
                while (stream.statistics().packetsReceived() < sent.get() && System.nanoTime() < deadline) {
                    Thread.sleep(10);
                }
                var statistics = stream.statistics();
                assertEquals(sent.get(), statistics.packetsReceived(), "packets lost on a perfect link");
                assertEquals(statistics.packetsReceived(), delivered.get(),
                        "packets counted received that reached no receiver");
            }
        }
    }

    @Test
    @DisplayName("installs the replacement's receivers before it is routed, so no packet is counted and lost")
    void receiversFirst() throws Exception {
        var pair = new RtpSessionTest.Pair();
        var old = pair.receive(videoReceiver().feedback(Set.of(FeedbackMechanism.NACK)).build());
        var sender = pair.left.createSendStream(video().build());
        send(pair, sender, 0, 5);
        var received = new ArrayList<Integer>();
        var empty = new ArrayList<Integer>();
        var replacement = pair.right.replaceReceiveStream(old, videoReceiver().payloadType(98, 90_000)
                        .feedback(Set.of(FeedbackMechanism.NACK)).build(),
                packet -> received.add(packet.sequence()), empty::add);
        send(pair, sender, 5, 5);
        assertEquals(10, replacement.statistics().packetsReceived());
        assertEquals(5, received.size(), "every packet the replacement counted reached its receiver");
        assertEquals(5, pair.received.size());
        assertTrue(empty.isEmpty());
    }

    @Test
    @DisplayName("refuses a configuration that signals another SSRC than the one the stream follows")
    void otherSsrc() throws Exception {
        var pair = new RtpSessionTest.Pair();
        var old = pair.receive(videoReceiver().build());
        send(pair, pair.left.createSendStream(video().build()), 0, 1);
        assertThrows(IllegalArgumentException.class,
                () -> pair.right.replaceReceiveStream(old, videoReceiver().ssrc(VIDEO_SSRC + 1).build()));
        assertEquals(List.of(old), pair.right.receiveStreams());
    }
}
