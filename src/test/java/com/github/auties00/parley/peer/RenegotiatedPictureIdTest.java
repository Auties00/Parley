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
import java.util.TreeMap;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A renegotiation that changes a video sender's stream configuration but keeps its SSRC continues one RTP stream
/// ("continued without a BYE, and on the same timeline"); its VP8 picture ids must continue too. RFC 7741 has the
/// picture id increment by one per picture, and a receiver (libwebrtc's reference finder) holds back delta frames
/// after a jump as if the pictures in between were lost, freezing the video until the next key frame.
@DisplayName("VP8 picture ids across a renegotiation that keeps the SSRC")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class RenegotiatedPictureIdTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer(RemoteTrackMode mode) {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .remoteTrackMode(mode)
                .build());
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
    @DisplayName("continue by one per picture")
    void pictureIds() throws Exception {
        try (var sender = peer(RemoteTrackMode.JITTER_BUFFERED); var receiver = peer(RemoteTrackMode.RAW_PACKETS)) {
            var camera = LocalTrack.video("cam");
            var transceiver = sender.addTransceiver(camera, TransceiverInit.of(TransceiverDirection.SENDONLY));
            var events = receiver.events();
            negotiate(sender, receiver);
            assertTrue(sender.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            RemoteTrack remote = null;
            try (events) {
                while (remote == null) {
                    if (events.next(TIMEOUT).orElseThrow() instanceof PeerConnectionEvent.Track track) {
                        remote = track.receiver().track();
                    }
                }
            }
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (!camera.isSending() && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            var ssrcBefore = transceiver.sender().layers().getFirst().ssrc();
            var pictureIds = new TreeMap<Long, Integer>();
            var ssrcs = new HashSet<Long>();
            try (var packets = remote.packets()) {
                for (var index = 0; index < 60; index++) {
                    if (index == 30) {
                        // Leaves VP8 first but drops the other video codecs: the stream configuration changes
                        transceiver.setCodecPreferences(sender.getCapabilities(MediaKind.VIDEO).codecs().stream()
                                .filter(codec -> !codec.name().equalsIgnoreCase("H264")).toList());
                        negotiate(sender, receiver);
                        Thread.sleep(300);
                    }
                    camera.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(new byte[]{
                            (byte) (index == 0 ? 0x10 : 0x11), 1, 2, 3}), index * 3000L, index == 0)
                            .withCodec(Codec.vp8()));
                    Thread.sleep(10);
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
                    // X=1, I=1, M=1: a 15-bit picture id in the third and fourth bytes
                    var id = (payload.get(base + 2) & 0x7F) << 8 | payload.get(base + 3) & 0xFF;
                    pictureIds.put(packet.timestamp(), id);
                }
            }
            assertEquals(ssrcBefore, transceiver.sender().layers().getFirst().ssrc(), "the SSRC is kept");
            assertEquals(1, ssrcs.size(), "one RTP stream: " + ssrcs);
            assertEquals(60, pictureIds.size(), "pictures received");
            var ordered = new ArrayList<>(pictureIds.values());
            for (var index = 1; index < ordered.size(); index++) {
                assertEquals((ordered.get(index - 1) + 1) & 0x7FFF, (int) ordered.get(index),
                        "picture " + index + " does not follow picture " + (index - 1) + ": " + ordered);
            }
        }
    }
}
