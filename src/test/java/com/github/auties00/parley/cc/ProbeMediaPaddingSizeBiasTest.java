package com.github.auties00.parley.cc;

import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.OptionalLong;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// The probe estimator leaves the last sent packet out of the send rate and the first received one out of the receive
/// rate, so a cluster whose first packet is larger than its last reads as one the path slowed down. A probe cluster
/// carries the media packets queued when it starts, so its padding must be at least as large as the packet it began
/// with, or a cluster that starts with a full-size video packet is measured as one that saturated the link although
/// the path delivered it at its send pace.
@DisplayName("probe cluster that starts with a queued media packet")
class ProbeMediaPaddingSizeBiasTest {
    private static final long MS = 1_000_000L;

    @ParameterizedTest(name = "{0} bit/s probe, a {1}-byte video packet queued")
    @CsvSource({"900000, 1200", "1800000, 1200", "2400000, 1200", "900000, 700"})
    @DisplayName("is measured at the rate it was sent when the path delivered it at its send pace")
    void deliveredAtSendPace(long probeBps, int mediaBytes) {
        var clock = new FakeClock(1_000 * MS);
        var pacer = new Pacer(clock, 750_000, 2_000 * MS, false, null, _ -> {
        });
        var cluster = ProbeCluster.of(1, probeBps, clock.nanos());
        var sent = new ArrayList<long[]>();
        // a padding source that sends exactly the bytes it is asked for
        pacer.setPaddingSource((bytes, probe) -> {
            if (Pacer.PROBE.isBound()) {
                sent.add(new long[]{clock.nanos(), bytes});
            }
            return bytes;
        });
        // a frame's packet waits in the queue when the probe starts, as when the probe is added mid-frame
        pacer.schedule(ByteBuffer.allocate(mediaBytes), Priority.VIDEO, 1, packet -> {
            if (Pacer.PROBE.isBound()) {
                sent.add(new long[]{clock.nanos(), packet.remaining()});
            }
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
        assertTrue(measured >= 0.9 * cluster.bitrateBps(), "a " + probeBps + " bit/s probe of packets " + sizes
                + " the path delivered at its send pace is measured at " + measured
                + " bit/s, as if it had saturated the link");
    }
}
