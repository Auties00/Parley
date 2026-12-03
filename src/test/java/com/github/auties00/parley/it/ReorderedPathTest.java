package com.github.auties00.parley.it;

import com.github.auties00.parley.peer.LocalEncodedTrack;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.RemoteTrack;
import com.github.auties00.parley.peer.TransceiverDirection;
import com.github.auties00.parley.peer.TransceiverInit;
import com.github.auties00.parley.stats.InboundRtpStreamStats;
import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static com.github.auties00.parley.it.Loopback.connect;
import static com.github.auties00.parley.it.Loopback.peer;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.describe;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.targetOver;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.videoWriter;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.waitForTarget;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.writtenTimestamp;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/// Media over a path that reorders but loses nothing: [LoopbackOnlyStack#setReorder] holds a share of the RTP and
/// RTCP datagrams back, so the SRTP replay window, the NACK generator, the jitter buffers and congestion control see
/// late packets together, through a real peer connection. Each scenario measures the in-order path first on the same
/// connection and compares the reordered one with it.
@DisplayName("over a reordering path")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class ReorderedPathTest {
    /// The bit rate of [PeerConnectionScenariosTest#videoWriter]'s 3,000-byte frames at 30 fps.
    private static final long WRITER_BITRATE = 3000 * 8 * 30;

    @Test
    @DisplayName("delivers every video frame intact and in order, retransmits at most the late packets and keeps the "
            + "target bitrate near the in-order one")
    void video() throws Exception {
        var stack = LoopbackOnlyStack.create();
        try (var a = peer(builder -> builder.networkStack(stack)); var b = peer()) {
            var track = LocalTrack.video("cam");
            a.pc.addTransceiver(track, TransceiverInit.of(TransceiverDirection.SENDONLY));
            connect(a, b);
            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            try (var _ = videoWriter(track, 3000, List.of())) {
                var inOrder = readFrames(remote, 60);
                // How far the in-order target ramps up depends on the host: a loaded one paces the writer late and
                // reads its own scheduling delay as queuing delay, so the target may settle below the writer's
                // 1.25 times. The scenario measures reordering, so it waits for that ramp-up without requiring it
                // and compares the reordered path with whatever the in-order one reached.
                waitForTarget(track, target -> target * 4 > WRITER_BITRATE * 5);
                var baseline = targetOver(track, Duration.ofSeconds(2)).mean();
                var inboundBefore = b.pc.getStats().all(InboundRtpStreamStats.class).getFirst();
                var outboundBefore = a.pc.getStats().all(OutboundRtpStreamStats.class).getFirst();
                assertTrue(inOrder.lostForGood() == 0, "the in-order path lost " + inOrder.lostForGood() + " frames");

                // One RTP or RTCP datagram in seven arrives 10 ms late, overtaken by those sent after it
                stack.setReorder(1.0 / 7, Duration.ofMillis(10), 0);
                var reordered = readFrames(remote, 150);
                var target = targetOver(track, Duration.ofSeconds(3));
                var inbound = b.pc.getStats().all(InboundRtpStreamStats.class).getFirst();
                var outbound = a.pc.getStats().all(OutboundRtpStreamStats.class).getFirst();
                var late = stack.reordered();
                assertTrue(late > 100, "datagrams held back: " + late);
                assertTrue(reordered.lostForGood() <= 1, reordered.lostForGood() + " of " + reordered.span()
                        + " frames lost for good on a path that loses nothing");
                var lost = inbound.packetsLost() - inboundBefore.packetsLost();
                assertTrue(lost <= 2, lost + " packets counted lost on a path that loses nothing");
                var discarded = inbound.packetsDiscarded() - inboundBefore.packetsDiscarded();
                assertTrue(discarded * 10 <= late, discarded + " packets discarded of " + late + " late ones");
                var retransmitted = outbound.retransmittedPacketsSent() - outboundBefore.retransmittedPacketsSent();
                assertTrue(retransmitted <= late + 10, retransmitted + " retransmissions for " + late
                        + " late packets");
                // The bit rate checks hold for the path the scenario asks for, 10 ms late: a host so loaded that the
                // held datagrams leave much later reorders like a 40 ms path, which is congestion to a delay-based
                // estimator, so they are skipped there (the delivery checks above stand either way)
                var holdBack = stack.meanHoldBack();
                assumeTrue(holdBack.compareTo(Duration.ofMillis(20)) <= 0, "the held datagrams were held "
                        + holdBack.toMillis() + " ms on average instead of 10 ms");
                // Below what the writer sends, the pacer drops frames no repair brings back: the target stays above
                // the writer's 1.25 times, or within a quarter of the in-order one where that settled lower
                var floor = Math.min(WRITER_BITRATE * 5, baseline * 3);
                assertTrue(target.mean() * 4 >= floor, "the target fell to a mean of " + target.mean()
                        + " bps (in order " + baseline + "), below the lesser of 1.25 times the " + WRITER_BITRATE
                        + " bps written and 0.75 times the in-order target");
                // A path that only reorders signals no congestion: with 1 in 7 packets 40 ms late instead the
                // target falls to about a sixth of the in-order one
                assertTrue(target.mean() * 3 >= baseline, "the target fell to a mean of " + target.mean()
                        + " bps from " + baseline + " bps in order");
            }
        }
    }

    @Test
    @DisplayName("plays out audio whose packets arrive late and out of order, counting no loss and discarding few")
    void audio() throws Exception {
        var stack = LoopbackOnlyStack.create();
        try (var a = peer(builder -> builder.networkStack(stack)); var b = peer()) {
            var track = LocalTrack.audio("mic");
            a.pc.addTrack(track, List.of("s"));
            connect(a, b);
            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            var inOrder = playOut(track, remote, 0, 100);
            var inboundBefore = b.pc.getStats().all(InboundRtpStreamStats.class).getFirst();
            assertTrue(inOrder >= 95, "the in-order path played " + inOrder + " of 100 frames");

            // One RTP or RTCP datagram in five arrives 30 ms late, a frame and a half after its successors
            stack.setReorder(0.2, Duration.ofMillis(30), 0);
            var played = playOut(track, remote, 100, 400);
            var inbound = b.pc.getStats().all(InboundRtpStreamStats.class).getFirst();
            var late = stack.reordered();
            assertTrue(late > 50, "datagrams held back: " + late);
            var received = inbound.packetsReceived() - inboundBefore.packetsReceived();
            assertTrue(received >= 398, received + " of 400 packets received on a path that loses nothing");
            var lost = inbound.packetsLost() - inboundBefore.packetsLost();
            assertTrue(lost <= 1, lost + " packets counted lost on a path that loses nothing");
            var discarded = inbound.packetsDiscarded() - inboundBefore.packetsDiscarded();
            assertTrue(discarded * 2 <= late, discarded + " packets discarded of " + late + " late ones");
            assertTrue(played >= 400 - late / 2, "played " + played + " of 400 frames with " + late + " late");
        }
    }

    /// The frames read from a track fed by [PeerConnectionScenariosTest#videoWriter], all intact and in order.
    ///
    /// @param count       the frames read
    /// @param span        the frames the writer wrote from the first read to the last
    /// @param lostForGood the frames of that span that never arrived
    private record Frames(int count, long span, long lostForGood) {
    }

    /// Reads `count` frames from `track`, checking each arrived intact and after the one before it.
    private static Frames readFrames(RemoteTrack track, int count) throws Exception {
        var timestamps = new ArrayList<Long>();
        var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
        try (var frames = track.frames()) {
            while (timestamps.size() < count && System.nanoTime() < deadline) {
                var frame = frames.next(Duration.ofMillis(500));
                if (frame.isEmpty()) {
                    continue;
                }
                var written = writtenTimestamp(frame.get().data());
                assertTrue(written.isPresent(), "frame " + timestamps.size() + " arrived corrupted: "
                        + describe(frame.get().data()));
                if (!timestamps.isEmpty()) {
                    assertTrue(written.getAsLong() > timestamps.getLast(), "frame " + written.getAsLong()
                            + " arrived after " + timestamps.getLast());
                }
                timestamps.add(written.getAsLong());
            }
        }
        assertTrue(timestamps.size() >= count, "received " + timestamps.size() + " of " + count + " frames");
        var span = (timestamps.getLast() - timestamps.getFirst()) / 3000 + 1;
        return new Frames(timestamps.size(), span, span - timestamps.size());
    }

    /// Writes `count` audio frames every 20 ms, the first the `first`-th of the track, and returns how many the
    /// remote track played out, waiting up to a second after the last one for the buffered ones.
    private static int playOut(LocalEncodedTrack track, RemoteTrack remote, int first, int count) throws Exception {
        var played = 0;
        try (var frames = remote.frames()) {
            var writer = Thread.ofVirtual().start(() -> {
                var start = System.nanoTime();
                for (var index = 0; index < count; index++) {
                    track.write(PeerConnectionLoopbackTest.opusFrame((first + index) * 960L));
                    var wait = start + (index + 1) * 20_000_000L - System.nanoTime();
                    if (wait > 0) {
                        try {
                            Thread.sleep(Duration.ofNanos(wait));
                        } catch (InterruptedException exception) {
                            return;
                        }
                    }
                }
            });
            var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
            while (played < count && System.nanoTime() < deadline) {
                var frame = frames.next(Duration.ofSeconds(1));
                if (frame.isPresent()) {
                    played++;
                } else if (!writer.isAlive()) {
                    break;
                }
            }
            writer.join();
        }
        return played;
    }
}
