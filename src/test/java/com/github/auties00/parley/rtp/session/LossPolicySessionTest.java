package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.rtcp.FullIntraRequest;
import com.github.auties00.parley.rtp.rtcp.Nack;
import com.github.auties00.parley.rtp.rtcp.PictureLossIndication;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The NACK and key frame escalation policies of a receive stream, driven through an RTP session on a manual clock:
/// packets are injected as the network delivers them, the session's timers run on each tick, and the feedback the
/// session sends is read back.
@DisplayName("receive-side loss policies")
class LossPolicySessionTest {
    private static final long SSRC = 500;

    /// A receiving session and one video stream of it, which injects packets and counts its feedback.
    private static final class Receiver {
        final TestNetwork net = new TestNetwork();
        final RtpSession session = net.session(net.right, 20).build();
        final RtpReceiveStream stream;

        Receiver(ReceiveStreamConfig.Builder config) {
            stream = session.createReceiveStream(config.build());
            // Until the first regular report has gone out, AVPF holds early feedback back
            run(1_500, 10);
            net.right.sentRtcp.clear();
        }

        Receiver(NackPolicy nack, KeyFrameEscalationPolicy escalation, Set<FeedbackMechanism> feedback) {
            this(ReceiveStreamConfig.bySsrc(SSRC, 96, 90_000).feedback(feedback).nackPolicy(nack)
                    .keyFrameEscalation(escalation));
        }

        void receive(int sequence) {
            net.right.rtpReceiver.receive(TestRtp.packet(SSRC, sequence, 96), net.clock.nanos());
        }

        /// Advances the clock by `millis` in steps of `step` milliseconds, running the session's timers at each.
        void run(long millis, long step) {
            for (var elapsed = 0L; elapsed < millis; elapsed += step) {
                net.clock.advanceMillis(step);
                session.tick();
            }
        }

        /// {@return the sequence numbers of the NACKs sent, one entry per NACK message}
        List<List<Integer>> nacks() {
            var out = new ArrayList<List<Integer>>();
            for (var nack : net.right.sentRtcpOf(Nack.class)) {
                out.add(nack.sequences());
            }
            return out;
        }

        int timesNacked(int sequence) {
            return (int) nacks().stream().filter(nack -> nack.contains(sequence)).count();
        }

        int plis() {
            return net.right.sentRtcpOf(PictureLossIndication.class).size();
        }

        int firs() {
            return net.right.sentRtcpOf(FullIntraRequest.class).size();
        }
    }

    private static final Set<FeedbackMechanism> NACK_PLI = Set.of(FeedbackMechanism.NACK, FeedbackMechanism.PLI);

    @Nested
    @DisplayName("NACK policy")
    class Nacks {
        @Test
        @DisplayName("asks for a missing packet as many times as the retry limit allows")
        void retryLimit() {
            var rx = new Receiver(NackPolicy.DEFAULT.withMaxRetries(2), KeyFrameEscalationPolicy.DEFAULT, NACK_PLI);
            rx.receive(1);
            rx.receive(3);
            rx.run(2_000, 10);
            assertEquals(2, rx.timesNacked(2), "nacks: " + rx.nacks());
        }

        @Test
        @DisplayName("waits the round-trip multiple between two NACKs of one packet")
        void rttMultiplier() {
            // No round trip is measured, so the retry interval is 100 ms times the multiplier
            var rx = new Receiver(NackPolicy.DEFAULT.withRttMultiplier(3), KeyFrameEscalationPolicy.DEFAULT,
                    NACK_PLI);
            rx.receive(1);
            rx.receive(3);
            assertEquals(1, rx.timesNacked(2), "NACKed as soon as the gap is seen");
            rx.run(290, 10);
            assertEquals(1, rx.timesNacked(2), "not again within three round trips");
            rx.run(20, 10);
            assertEquals(2, rx.timesNacked(2), "again once three round trips passed");
        }

        @Test
        @DisplayName("tracks at most the list size of missing packets, and gives a larger gap up for a key frame")
        void listSize() {
            var rx = new Receiver(NackPolicy.DEFAULT.withMaxListSize(50), KeyFrameEscalationPolicy.DEFAULT, NACK_PLI);
            rx.receive(1);
            rx.receive(42);
            assertEquals(List.of(40), rx.nacks().stream().map(List::size).toList(), "a gap of 40 fits");
            assertEquals(0, rx.plis());
            rx.receive(43 + 60);
            assertEquals(1, rx.nacks().size(), "a gap past the list is not NACKed");
            assertEquals(1, rx.plis(), "and asks for a key frame");
        }

        @Test
        @DisplayName("does not NACK a packet that arrives within the reorder tolerance, and NACKs one that does not")
        void reorderTolerance() {
            var rx = new Receiver(NackPolicy.DEFAULT.withReorderTolerance(Duration.ofMillis(50)),
                    KeyFrameEscalationPolicy.DEFAULT, NACK_PLI);
            rx.receive(1);
            rx.receive(3);
            rx.receive(4);
            rx.run(30, 10);
            rx.receive(2);
            rx.run(200, 10);
            assertEquals(List.of(), rx.nacks(), "the late packet was a reordering");
            rx.receive(6);
            var seen = rx.net.clock.nanos();
            assertEquals(seen + 50_000_000L, rx.stream.nextDeadline(), "the timer wakes when the tolerance runs out");
            rx.run(40, 10);
            assertEquals(0, rx.timesNacked(5), "not within the tolerance");
            rx.run(10, 10);
            assertEquals(1, rx.timesNacked(5), "once it passed");
        }

        @Test
        @DisplayName("rejects out-of-range values")
        void ranges() {
            assertThrows(IllegalArgumentException.class, () -> NackPolicy.DEFAULT.withMaxRetries(0));
            assertThrows(IllegalArgumentException.class, () -> NackPolicy.DEFAULT.withMaxRetries(256));
            assertThrows(IllegalArgumentException.class, () -> NackPolicy.DEFAULT.withMaxListSize(0));
            assertThrows(IllegalArgumentException.class,
                    () -> NackPolicy.DEFAULT.withMaxListSize(NackPolicy.MAX_LIST_SIZE + 1));
            assertThrows(IllegalArgumentException.class, () -> NackPolicy.DEFAULT.withRttMultiplier(0.05));
            assertThrows(IllegalArgumentException.class, () -> NackPolicy.DEFAULT.withRttMultiplier(Double.NaN));
            assertThrows(IllegalArgumentException.class,
                    () -> NackPolicy.DEFAULT.withReorderTolerance(Duration.ofMillis(-1)));
        }
    }

    @Nested
    @DisplayName("key frame escalation")
    class Escalation {
        @Test
        @DisplayName("sends no key frame request when a packet's retries run out, by default")
        void noRequestOnGiveUpByDefault() {
            var rx = new Receiver(NackPolicy.DEFAULT.withMaxRetries(2), KeyFrameEscalationPolicy.DEFAULT, NACK_PLI);
            rx.receive(1);
            rx.receive(3);
            rx.run(1_000, 10);
            assertEquals(0, rx.plis());
        }

        @Test
        @DisplayName("sends a PLI on the tick the last retry of a packet runs out")
        void requestOnGiveUp() {
            var rx = new Receiver(NackPolicy.DEFAULT.withMaxRetries(2),
                    KeyFrameEscalationPolicy.DEFAULT.withOnGiveUp(true), NACK_PLI);
            rx.receive(1);
            rx.receive(3);
            // NACKs at 0 ms and 100 ms; the packet is given up once a further round trip passes, at 200 ms
            rx.run(190, 10);
            assertEquals(2, rx.timesNacked(2));
            assertEquals(0, rx.plis(), "the last retry still has time");
            rx.run(10, 10);
            assertEquals(1, rx.plis(), "given up at 200 ms");
            rx.run(1_000, 10);
            assertEquals(1, rx.plis(), "one request per loss");
        }

        @Test
        @DisplayName("defers a request due within the minimum interval until it runs out")
        void minInterval() {
            var rx = new Receiver(NackPolicy.DEFAULT.withMaxRetries(1),
                    KeyFrameEscalationPolicy.DEFAULT.withOnGiveUp(true).withMinInterval(Duration.ofSeconds(1)),
                    NACK_PLI);
            rx.receive(1);
            rx.receive(3);
            rx.run(100, 10);
            assertEquals(1, rx.plis(), "the first loss, given up after one retry");
            var first = rx.net.clock.nanos();
            rx.receive(4);
            rx.receive(6);
            rx.run(100, 10);
            assertEquals(1, rx.plis(), "the second loss is given up within the interval");
            while (rx.net.clock.nanos() - first < 990_000_000L) {
                rx.run(10, 10);
            }
            assertEquals(1, rx.plis(), "still within the interval");
            rx.run(20, 10);
            assertEquals(2, rx.plis(), "sent once the interval ran out");
            assertEquals(2, rx.stream.statistics().pliCount());
        }

        @Test
        @DisplayName("coalesces the application's requests within the minimum interval")
        void coalescesApplicationRequests() throws Exception {
            var rx = new Receiver(NackPolicy.DEFAULT,
                    KeyFrameEscalationPolicy.DEFAULT.withMinInterval(Duration.ofMillis(50)), NACK_PLI);
            rx.receive(1);
            assertTrue(rx.stream.requestKeyFrame());
            rx.run(40, 10);
            assertFalse(rx.stream.requestKeyFrame(), "within 50 ms");
            rx.run(10, 10);
            assertTrue(rx.stream.requestKeyFrame(), "once 50 ms passed");
            assertEquals(2, rx.plis());
        }

        @Test
        @DisplayName("sends a FIR when the policy names it and the stream negotiated it")
        void fir() {
            var rx = new Receiver(NackPolicy.DEFAULT.withMaxListSize(10),
                    KeyFrameEscalationPolicy.DEFAULT.withMethod(KeyFrameMethod.FIR),
                    Set.of(FeedbackMechanism.NACK, FeedbackMechanism.PLI, FeedbackMechanism.FIR));
            rx.receive(1);
            rx.receive(30);
            assertEquals(1, rx.firs());
            assertEquals(0, rx.plis());
        }

        @Test
        @DisplayName("sends nothing when the stream did not negotiate the policy's method")
        void unnegotiatedMethod() {
            var rx = new Receiver(NackPolicy.DEFAULT.withMaxListSize(10),
                    KeyFrameEscalationPolicy.DEFAULT.withMethod(KeyFrameMethod.FIR), NACK_PLI);
            rx.receive(1);
            rx.receive(30);
            assertEquals(0, rx.firs());
            assertEquals(0, rx.plis());
        }

        @Test
        @DisplayName("never asks on its own when disabled, while the list is still cleared")
        void disabled() {
            var rx = new Receiver(NackPolicy.DEFAULT.withMaxListSize(10), KeyFrameEscalationPolicy.DEFAULT.disabled(),
                    NACK_PLI);
            rx.receive(1);
            rx.receive(30);
            rx.run(1_000, 10);
            assertEquals(0, rx.plis());
            assertEquals(List.of(), rx.nacks());
        }
    }

    @Nested
    @DisplayName("reconfigured on a running stream")
    class Reconfigured {
        private static ReceiveStreamConfig config(NackPolicy nack) {
            return ReceiveStreamConfig.bySsrc(SSRC, 96, 90_000).feedback(NACK_PLI).nackPolicy(nack).build();
        }

        @Test
        @DisplayName("times the next retry of a missing packet by the new round-trip multiplier")
        void rttMultiplier() {
            var rx = new Receiver(NackPolicy.DEFAULT, KeyFrameEscalationPolicy.DEFAULT, NACK_PLI);
            rx.receive(1);
            rx.receive(3);
            assertEquals(1, rx.timesNacked(2));
            rx.stream.reconfigure(_ -> config(NackPolicy.DEFAULT.withRttMultiplier(3)));
            rx.run(290, 10);
            assertEquals(1, rx.timesNacked(2), "the old 100 ms interval no longer applies");
            rx.run(20, 10);
            assertEquals(2, rx.timesNacked(2), "three round trips under the new multiplier");
        }

        @Test
        @DisplayName("holds the first NACK of a later gap for a reorder tolerance added mid-stream")
        void toleranceAdded() {
            var rx = new Receiver(NackPolicy.DEFAULT, KeyFrameEscalationPolicy.DEFAULT, NACK_PLI);
            rx.receive(1);
            rx.stream.reconfigure(_ -> config(NackPolicy.DEFAULT.withReorderTolerance(Duration.ofMillis(50))));
            rx.receive(3);
            rx.run(40, 10);
            assertEquals(0, rx.timesNacked(2), "within the tolerance");
            rx.run(20, 10);
            assertEquals(1, rx.timesNacked(2), "once it passed");
        }

        @Test
        @DisplayName("NACKs a gap held for its tolerance at once when the tolerance is removed")
        void toleranceRemoved() {
            var rx = new Receiver(NackPolicy.DEFAULT.withReorderTolerance(Duration.ofSeconds(1)),
                    KeyFrameEscalationPolicy.DEFAULT, NACK_PLI);
            rx.receive(1);
            rx.receive(3);
            rx.run(20, 10);
            assertEquals(0, rx.timesNacked(2));
            rx.stream.reconfigure(_ -> config(NackPolicy.DEFAULT));
            rx.run(10, 10);
            assertEquals(1, rx.timesNacked(2));
        }

        @Test
        @DisplayName("asks for a key frame on a give-up once the escalation policy says so")
        void escalation() {
            var rx = new Receiver(NackPolicy.DEFAULT.withMaxRetries(1), KeyFrameEscalationPolicy.DEFAULT, NACK_PLI);
            rx.receive(1);
            rx.receive(3);
            rx.run(500, 10);
            assertEquals(0, rx.plis(), "the default policy does not escalate a give-up");
            rx.stream.reconfigure(_ -> ReceiveStreamConfig.bySsrc(SSRC, 96, 90_000).feedback(NACK_PLI)
                    .nackPolicy(NackPolicy.DEFAULT.withMaxRetries(1))
                    .keyFrameEscalation(KeyFrameEscalationPolicy.DEFAULT.withOnGiveUp(true)).build());
            rx.receive(5);
            rx.run(500, 10);
            assertEquals(1, rx.plis());
        }

        @Test
        @DisplayName("refuses a new list size, which sizes the tracker, and changes nothing")
        void listSizeFixed() {
            var rx = new Receiver(NackPolicy.DEFAULT, KeyFrameEscalationPolicy.DEFAULT, NACK_PLI);
            var before = rx.stream.config();
            assertThrows(IllegalArgumentException.class, () ->
                    rx.stream.reconfigure(_ -> config(NackPolicy.DEFAULT.withMaxListSize(10))));
            assertEquals(before, rx.stream.config());
        }
    }
}
