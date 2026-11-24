package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacketWriter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// [ReceiveStreamConfig#reorderDelay()] is how long each packet after a gap is held for the missing ones, timed from
/// its own arrival: a packet behind several gaps is held once, not once per gap, so unrepaired loss (a lost ULPFEC
/// packet, a packet NACK gave up on) never makes delivery fall behind, and a packet behind a later gap waits its whole
/// delay even when an earlier gap is filled.
@DisplayName("reorder delay across several gaps")
class ReorderDelayCompoundsAcrossGapsTest {
    private static final long SSRC = 1111;
    private static final Duration DELAY = Duration.ofMillis(400);

    private static ByteBuffer media(int sequence) {
        return RtpPacketWriter.into(ByteBuffer.allocate(64)).ssrc(SSRC).payloadType(96).sequence(sequence)
                .timestamp(960L * sequence).payload(ByteBuffer.wrap(new byte[]{(byte) sequence})).finish();
    }

    private static ByteBuffer padding(int sequence) {
        return RtpPacketWriter.into(ByteBuffer.allocate(300)).ssrc(SSRC).payloadType(96).sequence(sequence)
                .timestamp(960L * sequence).padding(200).finish();
    }

    @Test
    @DisplayName("releases a held packet whose sequence number a padding-only packet reuses, and the tick returns")
    @Timeout(value = 20, unit = TimeUnit.SECONDS, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void paddingReusingHeldSequence() {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).build();
        var delivered = new ArrayList<Integer>();
        session.createReceiveStream(ReceiveStreamConfig.builder(96, 48_000).ssrc(SSRC).reorderDelay(DELAY).build(),
                packet -> delivered.add(packet.sequence()), sequence -> {
                });
        var receiver = net.right.rtpReceiver;
        // 12 is held behind the gap at 11, then a padding-only packet arrives with the same sequence number
        receiver.receive(media(10), net.clock.nanos());
        receiver.receive(media(12), net.clock.nanos());
        receiver.receive(padding(12), net.clock.nanos());
        net.clock.advanceMillis(DELAY.toMillis());
        session.tick();
        assertEquals(List.of(10, 12), delivered, "the held 12 was released out of its gap");
    }

    @Test
    @DisplayName("releases a packet behind two gaps once it was held for the reorder delay, not twice that")
    void twoGaps() {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).build();
        var delivered = new ArrayList<Integer>();
        session.createReceiveStream(ReceiveStreamConfig.builder(96, 48_000).ssrc(SSRC).reorderDelay(DELAY).build(),
                packet -> delivered.add(packet.sequence()), sequence -> {
                });
        var receiver = net.right.rtpReceiver;
        // 11 and 13 are lost for good; 12 and 14 arrive at the same instant, both right behind a gap
        receiver.receive(media(10), net.clock.nanos());
        receiver.receive(media(12), net.clock.nanos());
        receiver.receive(media(14), net.clock.nanos());
        net.clock.advanceMillis(DELAY.toMillis());
        session.tick();
        assertEquals(List.of(10, 12, 14), delivered, "14 arrived together with 12 and was held for the whole "
                + "reorder delay as well");
    }

    @Test
    @DisplayName("holds a packet behind a later gap for the whole reorder delay after an earlier gap was filled")
    void laterGapAfterFilledGap() {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).build();
        var delivered = new ArrayList<Integer>();
        session.createReceiveStream(ReceiveStreamConfig.builder(96, 48_000).ssrc(SSRC).reorderDelay(DELAY).build(),
                packet -> delivered.add(packet.sequence()), sequence -> {
                });
        var receiver = net.right.rtpReceiver;
        receiver.receive(media(10), net.clock.nanos());
        receiver.receive(media(12), net.clock.nanos());
        net.clock.advanceMillis(300);
        session.tick();
        // 14 opens a second gap 300 ms in, then 11 fills the first one
        receiver.receive(media(14), net.clock.nanos());
        net.clock.advanceMillis(50);
        receiver.receive(media(11), net.clock.nanos());
        net.clock.advanceMillis(50);
        session.tick();
        // 13 arrives 150 ms after 14, well within the reorder delay 14 is owed
        net.clock.advanceMillis(50);
        receiver.receive(media(13), net.clock.nanos());
        assertEquals(List.of(10, 11, 12, 13, 14), delivered, "14 was released out of its gap before its "
                + DELAY.toMillis() + " ms reorder delay ran out");
    }

    @Test
    @DisplayName("keeps the hold of every packet within the reorder delay under steady unrepaired loss")
    void steadyLoss() {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).build();
        var arrivals = new HashMap<Integer, Long>();
        var holds = new ArrayList<Long>();
        session.createReceiveStream(ReceiveStreamConfig.builder(96, 48_000).ssrc(SSRC).reorderDelay(DELAY).build(),
                packet -> holds.add(net.clock.nanos() - arrivals.get(packet.sequence())), sequence -> {
                });
        var receiver = net.right.rtpReceiver;
        // 50 packets a second, one in ten lost for good, for ten seconds
        for (var sequence = 0; sequence < 500; sequence++) {
            if (sequence % 10 != 5) {
                arrivals.put(sequence, net.clock.nanos());
                receiver.receive(media(sequence), net.clock.nanos());
            }
            for (var step = 0; step < 4; step++) {
                net.clock.advanceMillis(5);
                session.tick();
            }
        }
        var longest = holds.stream().mapToLong(Long::longValue).max().orElse(0);
        assertTrue(longest <= DELAY.toNanos() + 5_000_000L, "a packet was held " + longest / 1_000_000
                + " ms behind gaps with a reorder delay of " + DELAY.toMillis() + " ms; holds of the last packets: "
                + holdsMillis(holds.subList(Math.max(0, holds.size() - 5), holds.size())));
    }

    private static List<Long> holdsMillis(List<Long> holds) {
        return holds.stream().map(nanos -> nanos / 1_000_000).toList();
    }
}
