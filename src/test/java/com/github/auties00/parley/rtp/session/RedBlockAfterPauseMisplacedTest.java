package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import static com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.AUDIO;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 2198 names a redundant block by its timestamp offset alone, so the receive stream places it by the packet
/// duration. After a pause in the media (timestamps that jump while the sequence numbers stay consecutive) with every
/// packet between the place and the RED packet lost, only the packet taken before the place can tell the place is
/// wrong: the block must not be delivered under another lost frame's sequence number.
@DisplayName("RED block after a pause, every packet in between lost")
class RedBlockAfterPauseMisplacedTest {
    @ParameterizedTest(name = "distance {0}")
    @ValueSource(ints = {1, 2})
    @DisplayName("delivers a redundant block under the sequence number of the frame it repeats, or not at all")
    void blockKeepsItsSequenceNumber(int distance) throws Exception {
        var pair = new RtpSessionTest.Pair();
        var stream = pair.left.createSendStream(SendStreamConfig.builder("v", 7, 111, 48_000)
                .extensions(RtpSessionTest.EXTENSIONS).red(new RedConfig(63, distance)).build());
        pair.receive(ReceiveStreamConfig.builder(111, 48_000).mid("v").redPayloadType(63)
                .extensions(RtpSessionTest.EXTENSIONS).build());
        // Frames 2 and 3 are lost; frame 4 follows a pause of one 20 ms frame after frame 3
        long[] timestamps = {0, 960, 1920, 2880, 4800, 5760, 6720};
        var sent = new ArrayList<RtpPacket>();
        var count = new int[1];
        pair.net.left.dropRtp = packet -> {
            var index = count[0]++;
            return index == 2 || index == 3;
        };
        for (var i = 0; i < timestamps.length; i++) {
            stream.send(List.of(PacketizedPayload.of(RtpSessionTest.payload(i), false)), timestamps[i], AUDIO);
            sent.add(pair.net.left.sentRtp.getLast());
            pair.net.clock.advanceMillis(20);
            pair.net.deliver();
        }
        pair.net.clock.advanceMillis(2_000);
        pair.right.tick();
        pair.net.deliver();
        var deliveredValueBySequence = new TreeMap<Integer, Integer>();
        for (var packet : pair.received) {
            deliveredValueBySequence.put(packet.sequence(), RtpSessionTest.valueOf(packet));
        }
        assertTrue(deliveredValueBySequence.containsKey(sent.get(4).sequence()), "frame 4 was not delivered");
        for (var packet : pair.received) {
            var value = RtpSessionTest.valueOf(packet);
            assertEquals(sent.get(value).sequence(), packet.sequence(), "frame " + value + " (timestamp "
                    + packet.timestamp() + ") was delivered as sequence number " + packet.sequence() + ", which the"
                    + " sender gave frame " + (value - (sent.get(value).sequence() - packet.sequence()))
                    + "; delivered value by sequence number: " + deliveredValueBySequence);
        }
    }
}
