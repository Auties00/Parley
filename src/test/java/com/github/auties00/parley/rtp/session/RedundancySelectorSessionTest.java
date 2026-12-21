package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.rtp.fec.Red;
import com.github.auties00.parley.rtp.rtcp.ReceiverReport;
import com.github.auties00.parley.rtp.rtcp.ReceptionReport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.AUDIO;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.EXTENSIONS;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.patterned;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.values;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The [RedundancySelector] of a RED audio stream, driven through two RTP sessions: which earlier frames each packet
/// repeats, and how redundancy follows the loss the peer reports.
@DisplayName("RED redundancy selector")
class RedundancySelectorSessionTest {
    private static final long AUDIO_SSRC = 7;

    /// Repeats nothing while the peer reports no loss, the newest frame once it reports some, and two once it reports
    /// more than 5%.
    private static final class ByLoss implements RedundancySelector {
        final List<Integer> reported = new ArrayList<>();
        final List<Long> roundTrips = new ArrayList<>();
        private int fractionLost;

        @Override
        public void onReceptionReport(int fractionLost, long rttNanos) {
            this.fractionLost = fractionLost;
            reported.add(fractionLost);
            roundTrips.add(rttNanos);
        }

        @Override
        public Choice select(int age, long timestampOffset, int length, int room) {
            var frames = fractionLost == 0 ? 0 : fractionLost <= 13 ? 1 : 2;
            return age < frames ? Choice.REPEAT : Choice.STOP;
        }
    }

    private static int redundantBlocks(com.github.auties00.parley.rtp.RtpPacket packet) throws Exception {
        return Red.decode(packet.payload(), packet.timestamp()).size() - 1;
    }

    private static void sendFrame(RtpSendStream stream, int value) throws Exception {
        stream.send(List.of(PacketizedPayload.of(patterned(value, 40), true)), 960L * value, AUDIO);
    }

    private static void report(RtpSessionTest.Pair pair, int fractionLost) {
        RtpSessionMembershipTest.injectRtcp(pair.net, new ReceiverReport(20,
                List.of(new ReceptionReport(AUDIO_SSRC, fractionLost, 0, 0, 0, 0, 0))));
    }

    @Test
    @DisplayName("scales redundancy with the loss the peer reports, and recovers a loss once it repeats frames")
    void byLoss() throws Exception {
        var pair = new RtpSessionTest.Pair();
        var selector = new ByLoss();
        var stream = pair.left.createSendStream(SendStreamConfig.builder("v", AUDIO_SSRC, 111, 48_000)
                .extensions(EXTENSIONS).red(new RedConfig(63, 3).withSelectorFactory(() -> selector)).build());
        var rx = pair.receive(ReceiveStreamConfig.builder(111, 48_000).mid("v").redPayloadType(63)
                .extensions(EXTENSIONS).build());
        for (var value = 0; value < 3; value++) {
            sendFrame(stream, value);
            assertEquals(0, redundantBlocks(pair.net.left.sentRtp.getLast()), "no loss reported, frame " + value);
        }
        report(pair, 5);
        sendFrame(stream, 3);
        assertEquals(1, redundantBlocks(pair.net.left.sentRtp.getLast()), "some loss");
        report(pair, 50);
        sendFrame(stream, 4);
        assertEquals(2, redundantBlocks(pair.net.left.sentRtp.getLast()), "more than 5% lost");
        assertEquals(List.of(5, 50), selector.reported);
        assertTrue(selector.roundTrips.stream().allMatch(rtt -> rtt < 0), "no sender report was answered");
        pair.net.deliver();
        // Frame 5 is lost; frame 6 repeats it
        pair.net.left.dropRtp = packet -> packet.timestamp() == 960L * 5;
        sendFrame(stream, 5);
        pair.net.deliver();
        pair.net.left.dropRtp = packet -> false;
        sendFrame(stream, 6);
        pair.net.deliver();
        assertEquals(List.of(0, 1, 2, 3, 4, 5, 6), values(pair.received));
        assertEquals(1, rx.statistics().packetsRecovered());
    }

    @Test
    @DisplayName("leaves out the frames the selector skips while repeating older ones")
    void skip() throws Exception {
        var pair = new RtpSessionTest.Pair();
        var offered = new ArrayList<long[]>();
        RedundancySelector everyOther = (age, timestampOffset, length, room) -> {
            offered.add(new long[]{age, timestampOffset, length, room});
            return age % 2 == 0 ? RedundancySelector.Choice.SKIP : RedundancySelector.Choice.REPEAT;
        };
        var stream = pair.left.createSendStream(SendStreamConfig.builder("v", AUDIO_SSRC, 111, 48_000)
                .extensions(EXTENSIONS).red(new RedConfig(63, 3, 1_000, () -> everyOther)).build());
        for (var value = 0; value < 4; value++) {
            sendFrame(stream, value);
        }
        var last = pair.net.left.sentRtp.getLast();
        var blocks = Red.decode(last.payload(), last.timestamp());
        // Frames 2, 1 and 0 are offered as ages 0, 1 and 2: only frame 1 rides along
        assertEquals(2, blocks.size());
        assertEquals(patterned(1, 40), blocks.getFirst().data());
        assertEquals(patterned(3, 40), blocks.getLast().data());
        var lastOffers = offered.subList(offered.size() - 3, offered.size());
        assertEquals(List.of(0L, 1L, 2L), lastOffers.stream().map(offer -> offer[0]).toList());
        assertEquals(List.of(960L, 1920L, 2880L), lastOffers.stream().map(offer -> offer[1]).toList());
        assertTrue(lastOffers.stream().allMatch(offer -> offer[2] == 40));
        // The room shrinks by the frame repeated, 4 bytes of block header and its 40 bytes
        assertEquals(1_000 - 1 - 40, lastOffers.get(0)[3]);
        assertEquals(1_000 - 1 - 40, lastOffers.get(1)[3]);
        assertEquals(1_000 - 1 - 40 - 44, lastOffers.get(2)[3]);
        assertEquals(3, offered.size() - 3, "frames 1, 2 and 3 were offered 0, 1 and 2 earlier frames");
    }

    @Test
    @DisplayName("stops at the first frame the selector stops at")
    void stop() throws Exception {
        var pair = new RtpSessionTest.Pair();
        var stream = pair.left.createSendStream(SendStreamConfig.builder("v", AUDIO_SSRC, 111, 48_000)
                .extensions(EXTENSIONS).red(new RedConfig(63, 3)
                        .withSelectorFactory(() -> (age, offset, length, room) -> RedundancySelector.Choice.STOP))
                .build());
        for (var value = 0; value < 4; value++) {
            sendFrame(stream, value);
            assertEquals(0, redundantBlocks(pair.net.left.sentRtp.getLast()));
        }
    }

    @Test
    @DisplayName("gives each stream of a shared configuration a selector of its own, which hears only its reports")
    void sharedConfiguration() throws Exception {
        var pair = new RtpSessionTest.Pair();
        var created = new ArrayList<ByLoss>();
        var red = new RedConfig(63, 3).withSelectorFactory(() -> {
            var selector = new ByLoss();
            created.add(selector);
            return selector;
        });
        var first = pair.left.createSendStream(SendStreamConfig.builder("a", AUDIO_SSRC, 111, 48_000)
                .extensions(EXTENSIONS).red(red).build());
        var second = pair.left.createSendStream(SendStreamConfig.builder("b", AUDIO_SSRC + 1, 111, 48_000)
                .extensions(EXTENSIONS).red(red).build());
        assertEquals(2, created.size(), "one selector per stream");
        sendFrame(first, 0);
        sendFrame(second, 0);
        report(pair, 50);
        sendFrame(first, 1);
        assertEquals(1, redundantBlocks(pair.net.left.sentRtp.getLast()), "the reported stream repeats a frame");
        sendFrame(second, 1);
        assertEquals(0, redundantBlocks(pair.net.left.sentRtp.getLast()), "the other one heard no loss");
        assertEquals(List.of(50), created.get(0).reported);
        assertEquals(List.of(), created.get(1).reported);
    }

    @Test
    @DisplayName("keeps the stream's selector, and what it learned, across a reconfiguration with the same factory")
    void sameFactoryKeepsSelector() throws Exception {
        var pair = new RtpSessionTest.Pair();
        var created = new ArrayList<ByLoss>();
        RedundancySelector.Factory factory = () -> {
            var selector = new ByLoss();
            created.add(selector);
            return selector;
        };
        var stream = pair.left.createSendStream(SendStreamConfig.builder("v", AUDIO_SSRC, 111, 48_000)
                .extensions(EXTENSIONS).red(new RedConfig(63, 3, 1_000, factory)).build());
        sendFrame(stream, 0);
        report(pair, 50);
        stream.reconfigure(current -> SendStreamConfig.builder("v", AUDIO_SSRC, 111, 48_000).extensions(EXTENSIONS)
                .red(new RedConfig(63, 2, 1_000, factory)).build());
        // The redundancy restarts after the change, so the third frame after it has two earlier ones to repeat
        sendFrame(stream, 1);
        sendFrame(stream, 2);
        sendFrame(stream, 3);
        assertEquals(1, created.size());
        assertEquals(2, redundantBlocks(pair.net.left.sentRtp.getLast()), "the loss it heard still applies");
    }

    @Test
    @DisplayName("leaves the stream as it was when the factory of a reconfiguration fails")
    void failingFactory() throws Exception {
        var pair = new RtpSessionTest.Pair();
        var selector = new ByLoss();
        var initial = SendStreamConfig.builder("v", AUDIO_SSRC, 111, 48_000).extensions(EXTENSIONS)
                .red(new RedConfig(63, 3).withSelectorFactory(() -> selector)).build();
        var stream = pair.left.createSendStream(initial);
        assertThrows(NullPointerException.class, () -> stream.reconfigure(_ -> SendStreamConfig
                .builder("v", AUDIO_SSRC, 111, 48_000).extensions(EXTENSIONS)
                .red(new RedConfig(63, 2).withSelectorFactory(() -> null)).build()));
        assertSame(initial, stream.config());
        report(pair, 50);
        sendFrame(stream, 0);
        sendFrame(stream, 1);
        assertEquals(List.of(50), selector.reported);
        assertEquals(1, redundantBlocks(pair.net.left.sentRtp.getLast()));
    }

    @Test
    @DisplayName("hands the reports and the choices of a running stream to the selector a reconfiguration installs")
    void reconfigured() throws Exception {
        var pair = new RtpSessionTest.Pair();
        var first = new ByLoss();
        var second = new ByLoss();
        var stream = pair.left.createSendStream(SendStreamConfig.builder("v", AUDIO_SSRC, 111, 48_000)
                .extensions(EXTENSIONS).red(new RedConfig(63, 3).withSelectorFactory(() -> first)).build());
        sendFrame(stream, 0);
        report(pair, 50);
        sendFrame(stream, 1);
        assertEquals(1, redundantBlocks(pair.net.left.sentRtp.getLast()), "the first selector repeats a frame");
        stream.reconfigure(_ -> SendStreamConfig.builder("v", AUDIO_SSRC, 111, 48_000).extensions(EXTENSIONS)
                .red(new RedConfig(63, 3).withSelectorFactory(() -> second)).build());
        sendFrame(stream, 2);
        assertEquals(0, redundantBlocks(pair.net.left.sentRtp.getLast()), "the second one has heard no loss yet");
        report(pair, 5);
        sendFrame(stream, 3);
        assertEquals(1, redundantBlocks(pair.net.left.sentRtp.getLast()));
        assertEquals(List.of(50), first.reported, "the replaced selector hears nothing more");
        assertEquals(List.of(5), second.reported);
    }
}
