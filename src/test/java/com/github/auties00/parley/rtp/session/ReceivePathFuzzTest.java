package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.rtp.fec.Red;
import com.github.auties00.parley.rtp.fec.RedEncoder;
import com.github.auties00.parley.rtp.RtpFormatException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.VIDEO;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.Pair;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.payload;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.send;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.video;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.videoReceiver;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Adversarial probes of the receive path: a session whose stream negotiated RTX, RED, ULPFEC and NACK fed random
/// bytes and bit-flipped copies of real packets, RED payloads that do not parse, and RED timestamps across the 32-bit
/// wrap.
@DisplayName("receive path under hostile input")
class ReceivePathFuzzTest {
    @Test
    @DisplayName("survives 30,000 random and mutated RTP and RTCP datagrams without throwing")
    void mutated() throws Exception {
        var pair = new Pair();
        var stream = pair.left.createSendStream(video().rtx(2222, 97).fec(new FecConfig.Ulpfec(100, 101, 50))
                .feedback(Set.of(FeedbackMechanism.NACK)).build());
        pair.receive(videoReceiver().rtxPayloadType(97, 96).fec(new FecConfig.Ulpfec(100, 101, 0))
                .feedback(Set.of(FeedbackMechanism.NACK)).build());
        for (var frame = 0; frame < 20; frame++) {
            var payloads = new ArrayList<ByteBuffer>();
            for (var i = 0; i < 3; i++) {
                payloads.add(payload(frame * 3 + i));
            }
            send(stream, payloads, 3000L * frame, true, Map.of(), VIDEO);
        }
        var seeds = new ArrayList<byte[]>();
        for (var packet : pair.net.left.sentRtp) {
            var bytes = new byte[packet.length()];
            packet.buffer().get(packet.buffer().position(), bytes);
            seeds.add(bytes);
        }
        var random = FuzzInputs.random(41);
        var right = pair.net.right;
        for (var round = 0; round < FuzzInputs.iterations(30_000); round++) {
            byte[] datagram;
            if (random.nextInt(4) == 0) {
                datagram = new byte[random.nextInt(80)];
                random.nextBytes(datagram);
                if (datagram.length > 0) {
                    datagram[0] = (byte) (0x80 | datagram[0] & 0x3F);
                }
            } else {
                datagram = seeds.get(random.nextInt(seeds.size())).clone();
                for (var flips = 1 + random.nextInt(4); flips > 0; flips--) {
                    var at = random.nextInt(datagram.length);
                    datagram[at] ^= (byte) (1 << random.nextInt(8));
                }
                if (random.nextInt(8) == 0) {
                    datagram = java.util.Arrays.copyOf(datagram, random.nextInt(datagram.length + 1));
                }
            }
            var copy = datagram;
            var rtcp = random.nextInt(5) == 0;
            assertDoesNotThrow(() -> {
                if (rtcp) {
                    right.rtcpReceiver.receive(ByteBuffer.wrap(copy), pair.net.clock.nanos());
                } else {
                    right.rtpReceiver.receive(ByteBuffer.wrap(copy), pair.net.clock.nanos());
                }
            }, "round " + round);
            if (round % 100 == 0) {
                pair.net.clock.advanceMillis(7);
                pair.right.tick();
                pair.net.deliver();
            }
        }
    }

    @Test
    @DisplayName("decodes random RED payloads with RtpFormatException as the only failure")
    void redGarbage() {
        var random = FuzzInputs.random(5);
        for (var round = 0; round < FuzzInputs.iterations(50_000); round++) {
            var bytes = new byte[random.nextInt(40)];
            random.nextBytes(bytes);
            try {
                var blocks = Red.decode(ByteBuffer.wrap(bytes), random.nextLong(0x1_0000_0000L));
                var total = 0;
                for (var block : blocks) {
                    total += block.data().remaining();
                }
                assertTrue(total <= bytes.length);
            } catch (RtpFormatException expected) {
                // Malformed input is reported this way
            }
        }
    }

    @Test
    @DisplayName("keeps RED redundancy across the RTP timestamp wrap")
    void redWrap() throws RtpFormatException {
        var encoder = new RedEncoder(2, 1300);
        // The second frame is at 0x00000000: the first is 960 ticks before the wrap
        var timestamps = new long[]{0xFFFF_FC40L, 0x0000_0000L, 0x0000_03C0L};
        ByteBuffer last = null;
        for (var index = 0; index < timestamps.length; index++) {
            last = encoder.encode(111, timestamps[index], ByteBuffer.wrap(new byte[]{(byte) index}));
        }
        var blocks = Red.decode(last, timestamps[2]);
        assertEquals(3, blocks.size());
        assertEquals(List.of(timestamps[0], timestamps[1], timestamps[2]),
                blocks.stream().map(Red.Block::timestamp).toList());
        var late = encoder.encode(111, timestamps[0], ByteBuffer.wrap(new byte[]{9}));
        assertEquals(1, Red.decode(late, timestamps[0]).size(), "a late frame carries no redundancy from later ones");
        var next = encoder.encode(111, (timestamps[2] + 960) & 0xFFFFFFFFL, ByteBuffer.wrap(new byte[]{3}));
        assertEquals(List.of(timestamps[1], timestamps[2]), Red.decode(next, (timestamps[2] + 960) & 0xFFFFFFFFL)
                .stream().filter(block -> !block.primary()).map(Red.Block::timestamp).toList(),
                "the late frame did not displace a newer one");
    }

    @Test
    @DisplayName("keeps loss statistics right across a sequence number wrap with reordering")
    void sequenceWrap() throws Exception {
        var pair = new Pair();
        var rx = pair.receive(videoReceiver().ssrc(4242).build());
        var order = new int[]{65_533, 65_535, 65_534, 1, 0, 3, 2, 4};
        for (var sequence : order) {
            pair.net.right.rtpReceiver.receive(RtpSessionMembershipTest.rtp(4242, sequence), pair.net.clock.nanos());
        }
        var statistics = rx.statistics();
        assertEquals(order.length, statistics.packetsReceived());
        assertEquals(0, statistics.packetsLost());
        pair.net.right.rtpReceiver.receive(RtpSessionMembershipTest.rtp(4242, 10), pair.net.clock.nanos());
        assertEquals(5, rx.statistics().packetsLost());
    }
}
