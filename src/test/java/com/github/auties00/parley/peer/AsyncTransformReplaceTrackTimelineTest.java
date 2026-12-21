package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.TreeMap;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// A sender with an encoded transform that hands its output back later, from another thread (as an end-to-end
/// encryption transform on a worker does, which `EncodedTransform` allows), keeps its RTP timestamps moving forward
/// across `replaceTrack`: a frame of the old track still in the transform when the track is replaced must not anchor
/// the new track's timeline in the old track's timestamp space.
@DisplayName("sender RTP timeline with an asynchronous encoded transform")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class AsyncTransformReplaceTrackTimelineTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer(RemoteTrackMode mode) {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .remoteTrackMode(mode)
                .build());
    }

    @Test
    @DisplayName("keeps the timestamps moving forward across replaceTrack while old frames are in the transform")
    void replaceTrack() throws Exception {
        var worker = Executors.newSingleThreadScheduledExecutor();
        try (var sender = peer(RemoteTrackMode.JITTER_BUFFERED); var receiver = peer(RemoteTrackMode.RAW_PACKETS)) {
            var first = LocalTrack.audio("first");
            var rtpSender = sender.addTrack(first, "s");
            // Hands each frame back 30 ms later, in order, as an asynchronous transform does
            rtpSender.setTransform((frame, output) -> worker.schedule(() -> output.accept(frame), 30,
                    TimeUnit.MILLISECONDS));
            var events = receiver.events();
            sender.setLocalDescription(sender.createOffer());
            assertTrue(sender.awaitIceGatheringComplete(TIMEOUT));
            receiver.setRemoteDescription(sender.localDescription().orElseThrow());
            receiver.setLocalDescription(receiver.createAnswer());
            assertTrue(receiver.awaitIceGatheringComplete(TIMEOUT));
            sender.setRemoteDescription(receiver.localDescription().orElseThrow());
            assertTrue(sender.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            assertTrue(receiver.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            RemoteTrack remote = null;
            try (events) {
                while (remote == null) {
                    if (events.next(TIMEOUT).orElseThrow() instanceof PeerConnectionEvent.Track track) {
                        remote = track.receiver().track();
                    }
                }
            }
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (!first.isSending() && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertTrue(first.isSending(), "the sender is negotiated to send");
            // Timestamps by unwrapped sequence number, so loopback reordering does not matter
            var timestamps = new TreeMap<Long, Long>();
            var highest = Long.MIN_VALUE;
            try (var packets = remote.packets()) {
                var second = LocalTrack.audio("second");
                for (var index = 0; index < 100; index++) {
                    if (index == 50) {
                        rtpSender.replaceTrack(second);
                    }
                    // Both tracks' encoders start at timestamp zero, as an encoder restarted for a new source does
                    var track = index < 50 ? first : second;
                    track.write(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(new byte[]{1, 2, 3}),
                            (index % 50) * 960L, true));
                    Thread.sleep(5);
                }
                var wait = System.nanoTime() + TIMEOUT.toNanos();
                while (timestamps.size() < 90 && System.nanoTime() < wait) {
                    var packet = packets.next(Duration.ofMillis(500));
                    if (packet.isEmpty()) {
                        break;
                    }
                    var sequence = (long) packet.get().packet().sequence();
                    if (highest != Long.MIN_VALUE) {
                        var delta = (sequence - highest) & 0xFFFF;
                        sequence = highest + (delta >= 0x8000 ? delta - 0x10000 : delta);
                    }
                    highest = highest == Long.MIN_VALUE ? sequence : Math.max(highest, sequence);
                    timestamps.put(sequence, packet.get().packet().timestamp());
                }
            }
            assertTrue(timestamps.size() >= 90, "packets received: " + timestamps.size());
            var ordered = new ArrayList<>(timestamps.values());
            assertTrue(ordered.getFirst() != 0, "the stream starts at a random timestamp");
            for (var index = 1; index < ordered.size(); index++) {
                var step = (ordered.get(index) - ordered.get(index - 1)) & 0xFFFF_FFFFL;
                assertTrue(step > 0 && step < 0x8000_0000L, "timestamp " + index + " moves backwards: "
                        + ordered.get(index - 1) + " -> " + ordered.get(index));
            }
        } finally {
            worker.shutdownNow();
        }
    }
}
