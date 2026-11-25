package com.github.auties00.parley.cc;

import com.github.auties00.parley.rtp.rtcp.TransportFeedback;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority;
import com.github.auties00.parley.rtp.session.SentPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.OptionalLong;
import java.util.PriorityQueue;
import java.util.function.BiConsumer;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the size of probe packets: the probe estimator leaves the last sent packet out of the send rate and the first
/// received one out of the receive rate, so a cluster of uneven packets the path delivers at its send pace reads as one
/// that saturated the link. The pacer sizes probe padding evenly so that such a cluster measures at its send rate and
/// exponential probing goes on over an unlimited path.
@DisplayName("probe packet size bias")
class ProbePacketSizeBiasTest {
    private static final long MS = 1_000_000L;

    @Test
    @DisplayName("measures a cluster the pacer sent and the path delivered at its send pace at the rate it was sent")
    void deliveredAtSendPace() {
        var clock = new FakeClock(1_000 * MS);
        var pacer = new Pacer(clock, 750_000, 2_000 * MS, false, null, _ -> {
        });
        var cluster = ProbeCluster.of(1, 1_800_000, clock.nanos());
        var sent = new ArrayList<long[]>();
        // a padding source that sends exactly the bytes it is asked for
        pacer.setPaddingSource((bytes, probe) -> {
            if (Pacer.PROBE.isBound()) {
                sent.add(new long[]{clock.nanos(), bytes});
            }
            return bytes;
        });
        pacer.addProbe(cluster);
        for (var step = 0; step < 1_000 && sent.size() < 64; step++) {
            var next = pacer.process(clock.nanos());
            if (next == Long.MAX_VALUE || next - clock.nanos() > 100 * MS) {
                break;
            }
            clock.set(Math.max(next, clock.nanos() + 1));
        }
        var estimator = new ProbeBitrateEstimator();
        var estimate = OptionalLong.empty();
        for (var packet : sent) {
            // an unloaded path: every packet arrives 5 ms after it left
            var result = estimator.onProbePacket(cluster, packet[0], packet[0] + 5 * MS, (int) packet[1],
                    false, clock.nanos());
            if (result.isPresent()) {
                estimate = result;
            }
        }
        var sizes = sent.stream().map(packet -> packet[1]).toList();
        var measured = estimate.orElseThrow();
        assertTrue(measured >= 0.9 * cluster.bitrateBps(), "a 1.8 Mbit/s probe of packets " + sizes + " the path "
                + "delivered at its send pace is measured at " + measured + " bit/s, as if it had saturated the link");
    }

    @Test
    @DisplayName("probes an unlimited, loss-free path with no jitter beyond 3 Mbit/s within three seconds")
    void exponentialProbingOnIdlePath() {
        var clock = new FakeClock(1_000 * MS);
        var events = new PriorityQueue<long[]>((a, b) -> a[0] != b[0] ? Long.compare(a[0], b[0]) : Long.compare(a[1], b[1]));
        var actions = new HashMap<Long, Runnable>();
        long[] order = {0};
        var controller = new GoogleCongestionController(CongestionConfig.defaults().withClock(clock), false);
        var pacer = controller.pacer();
        BiConsumer<Long, Runnable> schedule = (at, action) -> {
            var id = order[0]++;
            actions.put(id, action);
            events.add(new long[]{at, id});
        };
        var receiver = TransportFeedbackGenerator.create(2, clock, packet -> {
            var feedback = (TransportFeedback) packet;
            schedule.accept(clock.nanos() + 5 * MS, () -> controller.onTransportFeedback(feedback, clock.nanos()));
        });
        int[] transportSequence = {0};
        boolean[] videoSent = {false};
        // an unlimited path with a 5 ms one-way delay, no loss, no jitter
        BiConsumer<Integer, Priority> transmit = (size, priority) -> {
            var sequence = transportSequence[0]++ & 0xFFFF;
            controller.onPacketSent(new SentPacket(sequence, size, clock.nanos(), priority, false, 1, sequence));
            schedule.accept(clock.nanos() + 5 * MS, () -> receiver.onPacketReceived(1, sequence, size, clock.nanos()));
        };
        // a padding source that sends exactly the bytes it is asked for, once video has been sent
        pacer.setPaddingSource((bytes, probe) -> {
            if (!videoSent[0]) {
                return 0;
            }
            transmit.accept(bytes, Priority.PADDING);
            return bytes;
        });
        var start = clock.nanos();
        var nextFrame = start;
        var nextFeedback = start + 50 * MS;
        var pacerNext = start;
        var end = start + 3_000 * MS;
        while (clock.nanos() < end) {
            var next = Math.min(Math.min(nextFrame, nextFeedback), Math.max(pacerNext, clock.nanos() + 1));
            if (!events.isEmpty()) {
                next = Math.min(next, events.peek()[0]);
            }
            clock.set(Math.min(Math.max(next, clock.nanos()), end));
            while (!events.isEmpty() && events.peek()[0] <= clock.nanos()) {
                actions.remove(events.poll()[1]).run();
            }
            if (clock.nanos() >= nextFrame) {
                // an encoder that follows the target at 30 frames a second
                var bytes = (int) (controller.currentTarget().bitsPerSecond() / 8 / 30);
                while (bytes > 0) {
                    var size = Math.min(1200, bytes);
                    bytes -= size;
                    pacer.schedule(ByteBuffer.allocate(size), Priority.VIDEO, 1, packet -> {
                        videoSent[0] = true;
                        transmit.accept(packet.remaining(), Priority.VIDEO);
                    });
                }
                nextFrame += 1_000_000_000L / 30;
            }
            if (clock.nanos() >= nextFeedback) {
                receiver.sendFeedback();
                nextFeedback += 50 * MS;
            }
            pacerNext = pacer.process(clock.nanos());
        }
        var target = controller.currentTarget().bitsPerSecond();
        assertTrue(target >= 3_000_000, "three seconds into a call over an unlimited path with a 10 ms round trip and "
                + "no loss or jitter the target is " + target + " bit/s");
    }
}
