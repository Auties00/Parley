package com.github.auties00.parley.it;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.peer.Configuration;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.TransceiverDirection;
import com.github.auties00.parley.peer.TransceiverInit;
import com.github.auties00.parley.stats.RemoteOutboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

import static com.github.auties00.parley.it.Loopback.connect;
import static com.github.auties00.parley.it.Loopback.peer;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A peer connection's video assemblers wait for a missing packet three measured round trips (within their bounds),
/// so on a path whose round trip is 350 ms, or longer than the half second of the default maximum wait, the
/// retransmission the receive stream NACKs arrives before its frame is given up, and NACK and RTX repair the loss.
/// The receiving peer only receives, so it measures the round trip from the extended reports answering its receiver
/// reference times. FEC is left out so the loss is NACK's to repair.
@DisplayName("video over a lossy path with a long round trip")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class VideoRepairOverLongRoundTripTest {
    @ParameterizedTest(name = "{0} ms round trip")
    @ValueSource(ints = {100, 350, 600, 800})
    @DisplayName("repairs lost video packets with NACK and RTX")
    void repaired(int roundTripMillis) throws Exception {
        RealtimeTimer.assumeRealtime();
        var half = Duration.ofMillis(roundTripMillis).dividedBy(2);
        // Without FEC, which would hide the loss NACK and RTX have to repair
        var codecs = new ArrayList<Codec>();
        for (var codec : Configuration.builder().build().codecs()) {
            var subtype = codec.mimeType().toLowerCase(Locale.ROOT);
            if (!subtype.equals("video/ulpfec") && !subtype.startsWith("video/flexfec") && !subtype.equals("video/red")) {
                codecs.add(codec);
            }
        }
        var lossy = LoopbackOnlyStack.create();
        try (var a = peer(builder -> builder.codecs(codecs)
                .networkStack(DelayingStack.over(lossy, half, Duration.ZERO, 0, 1)));
             var b = peer(builder -> builder.codecs(codecs)
                     .networkStack(DelayingStack.over(LoopbackOnlyStack.create(), half, Duration.ZERO, 0, 2)))) {
            var track = LocalTrack.video("cam");
            a.pc.addTransceiver(track, TransceiverInit.of(TransceiverDirection.SENDONLY));
            connect(a, b);
            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            try (var _ = PeerConnectionScenariosTest.videoWriter(track, 3000, List.of())) {
                PeerConnectionScenariosTest.assertFrames(remote, 15);
                // until the receiver measured the round trip its assemblers wait the default 100 ms one three times, so
                // the loss starts once it has
                awaitRoundTrip(b);
                // 2% of the media datagrams (every RTP packet of a 3000-byte frame) are lost on the way to b
                lossy.setLoss(0.02, 300);
                var timestamps = new ArrayList<Long>();
                var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(60);
                try (var frames = remote.frames()) {
                    while (timestamps.size() < 300 && System.nanoTime() < deadline) {
                        var frame = frames.next(Duration.ofMillis(500));
                        if (frame.isEmpty()) {
                            continue;
                        }
                        var written = PeerConnectionScenariosTest.writtenTimestamp(frame.get().data());
                        written.ifPresent(timestamps::add);
                    }
                }
                assertTrue(timestamps.size() >= 30, "received " + timestamps.size() + " frames");
                var span = (timestamps.getLast() - timestamps.getFirst()) / 3000 + 1;
                var lost = span - timestamps.size();
                // About three packets a frame at 2% loss: without repair about 6% of the frames lose a packet, and
                // each takes the frames after it until the next key frame (every 30 frames) or PLI, which lost about
                // 65% of the frames with a fixed 300 ms wait; a wait that covers the round trip loses 0 to 7 of 300,
                // and at most the 30 frames of one group of pictures in about one run of four
                assertTrue(lost * 8 <= span, lost + " of " + span + " frames lost for good despite NACK and RTX at a "
                        + roundTripMillis + " ms round trip");
            }
        }
    }

    /// Waits until `peer` measured a round trip through the extended reports answering its receiver reference times.
    private static void awaitRoundTrip(Loopback.Peer peer) throws InterruptedException {
        var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
        while (peer.pc.getStats().all(RemoteOutboundRtpStreamStats.class).stream()
                .noneMatch(stats -> stats.roundTripTime().isPresent())) {
            assertTrue(System.nanoTime() < deadline, "the receiver measured no round trip");
            Thread.sleep(50);
        }
    }
}
