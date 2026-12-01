package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A call negotiated without BUNDLE runs its video over a transport of its own; when a later offer bundles the
/// sections, the video section moves onto the bundle transport and its sender continues the same RTP stream there:
/// the same SSRC, the next sequence numbers and the same timeline. Its VP8 picture ids must continue too. RFC 7741
/// has the picture id increment by one per picture, and a receiver holds back the delta frames after a jump as if
/// the pictures in between were lost.
@DisplayName("VP8 picture ids of a section that moves into a BUNDLE group")
@Timeout(value = 90, unit = TimeUnit.SECONDS)
class MovedIntoBundlePictureIdTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer(BundlePolicy policy, RemoteTrackMode mode) {
        return PeerConnection.create(Configuration.builder()
                .bundlePolicy(policy)
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .remoteTrackMode(mode)
                .build());
    }

    private static JsepDescription unbundled(JsepDescription description) {
        return JsepDescription.offer(description.sdp().lines().filter(line -> !line.startsWith("a=group:BUNDLE"))
                .collect(Collectors.joining("\r\n", "", "\r\n")));
    }

    private static void negotiate(PeerConnection offerer, PeerConnection answerer) throws InterruptedException {
        offerer.setLocalDescription(offerer.createOffer());
        assertTrue(offerer.awaitIceGatheringComplete(TIMEOUT));
        answerer.setRemoteDescription(offerer.localDescription().orElseThrow());
        answerer.setLocalDescription(answerer.createAnswer());
        assertTrue(answerer.awaitIceGatheringComplete(TIMEOUT));
        offerer.setRemoteDescription(answerer.localDescription().orElseThrow());
    }

    @Test
    @DisplayName("continue by one per picture on the SSRC, sequence numbers and timeline the stream keeps")
    void movedIntoBundle() throws Exception {
        try (var a = peer(BundlePolicy.MAX_COMPAT, RemoteTrackMode.JITTER_BUFFERED);
             var b = peer(BundlePolicy.BALANCED, RemoteTrackMode.RAW_PACKETS)) {
            var camera = LocalTrack.video("cam");
            a.addTrack(LocalTrack.audio("mic"), List.of("s"));
            a.addTrack(camera, List.of("s"));
            var events = b.events();
            a.setLocalDescription(a.createOffer());
            assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
            b.setRemoteDescription(unbundled(a.localDescription().orElseThrow()));
            b.setLocalDescription(b.createAnswer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            a.setRemoteDescription(b.localDescription().orElseThrow());
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            assertTrue(b.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            RemoteTrack remote = null;
            try (events) {
                while (remote == null) {
                    if (events.next(TIMEOUT).orElseThrow() instanceof PeerConnectionEvent.Track track
                            && track.receiver().track().kind() == MediaKind.VIDEO) {
                        remote = track.receiver().track();
                    }
                }
            }
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (!camera.isSending() && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            var pictureIds = new ArrayList<Integer>();
            var sequences = new ArrayList<Integer>();
            var timestamps = new ArrayList<Long>();
            var ssrcs = new HashSet<Long>();
            try (var packets = remote.packets()) {
                for (var index = 0; index < 60; index++) {
                    if (index == 30) {
                        negotiate(a, b);
                        Thread.sleep(1000);
                    }
                    camera.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(new byte[]{
                            (byte) (index == 0 ? 0x10 : 0x11), 1, 2, 3}), index * 3000L, index == 0)
                            .withCodec(Codec.vp8()));
                    Thread.sleep(20);
                }
                var wait = System.nanoTime() + TIMEOUT.toNanos();
                while (pictureIds.size() < 60 && System.nanoTime() < wait) {
                    var next = packets.next(Duration.ofMillis(500));
                    if (next.isEmpty()) {
                        break;
                    }
                    var packet = next.get().packet();
                    if (!next.get().media() || packet.payloadType() != 96) {
                        continue;
                    }
                    ssrcs.add(packet.ssrc());
                    var payload = packet.payload();
                    var base = payload.position();
                    pictureIds.add((payload.get(base + 2) & 0x7F) << 8 | payload.get(base + 3) & 0xFF);
                    sequences.add(packet.sequence());
                    timestamps.add(packet.timestamp());
                }
            }
            assertEquals(1, ssrcs.size(), "one RTP stream: " + ssrcs);
            assertEquals(60, pictureIds.size(), "pictures received");
            for (var index = 1; index < sequences.size(); index++) {
                // other packets of the stream (forward error correction) share the sequence space
                var step = (sequences.get(index) - sequences.get(index - 1)) & 0xFFFF;
                assertTrue(step > 0 && step < 10, "the sequence numbers continue across the move: " + sequences);
                var ticks = (timestamps.get(index) - timestamps.get(index - 1)) & 0xFFFF_FFFFL;
                assertTrue(ticks > 0 && ticks < 60 * 90_000L, "the timestamps continue across the move: "
                        + timestamps);
            }
            for (var index = 1; index < pictureIds.size(); index++) {
                assertEquals((pictureIds.get(index - 1) + 1) & 0x7FFF, (int) pictureIds.get(index),
                        "picture " + index + " (sequence " + sequences.get(index) + ") does not follow picture "
                                + (index - 1) + " (sequence " + sequences.get(index - 1) + "): " + pictureIds);
            }
        }
    }
}
