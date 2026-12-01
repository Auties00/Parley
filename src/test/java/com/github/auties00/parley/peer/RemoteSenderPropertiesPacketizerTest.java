package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.OptionalInt;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// The `sprop-` format parameters of the remote `a=fmtp` describe the stream the remote side sends (RFC 7798 section
/// 7.1), so they never shape the packetizer of the stream Parley sends: an answerer that declares decoding order
/// numbers for its own H.265 stream still receives Parley's frames.
@DisplayName("Parley's H.265 packetizer ignores the remote side's sender properties")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class RemoteSenderPropertiesPacketizerTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);
    private static final Codec H265 = new Codec("video/H265", 90000, OptionalInt.empty(), Map.of("level-id", "93",
            "profile-id", "1", "tier-flag", "0", "tx-mode", "SRST"));

    /// The Annex B start code.
    private static final byte[] START = {0, 0, 0, 1};
    /// A video parameter set with id 0.
    private static final byte[] VPS = {0x40, 0x01, 0x0C, 0x0F, (byte) 0xFF, (byte) 0xF8};
    /// A sequence parameter set with id 0 naming VPS 0: Main profile, level 3.1, 640x480.
    private static final byte[] SPS = {0x42, 0x01, 0x01, 0x01, 0x60, 0x00, 0x00, 0x00, (byte) 0x90, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x5D, (byte) 0xA0, 0x05, 0x02, 0x01, (byte) 0xE1, 0x65, (byte) 0x80};
    /// A picture parameter set with id 0 naming SPS 0.
    private static final byte[] PPS = {0x44, 0x01, (byte) 0xC4};

    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .codecs(List.of(Codec.opus(), H265))
                .build());
    }

    @Test
    @DisplayName("sends H.265 frames to a peer that declares decoding order numbers for its own stream")
    void remoteSpropMaxDonDiff() throws Exception {
        try (var sender = peer(); var receiver = peer()) {
            var camera = LocalTrack.video("cam");
            sender.addTrack(camera, "s");
            var events = receiver.events();
            sender.setLocalDescription(sender.createOffer());
            assertTrue(sender.awaitIceGatheringComplete(TIMEOUT));
            receiver.setRemoteDescription(sender.localDescription().orElseThrow());
            receiver.setLocalDescription(receiver.createAnswer());
            assertTrue(receiver.awaitIceGatheringComplete(TIMEOUT));
            // The answerer declares that the H.265 stream it would send carries decoding order numbers
            var answer = receiver.localDescription().orElseThrow().sdp()
                    .replace("tx-mode=SRST", "tx-mode=SRST;sprop-max-don-diff=2;sprop-depack-buf-nalus=4");
            assertTrue(answer.contains("sprop-max-don-diff=2"), answer);
            sender.setRemoteDescription(JsepDescription.answer(answer));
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
            while (!camera.isSending() && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            var received = 0;
            var refused = 0;
            try (var frames = remote.frames()) {
                for (var index = 0; received < 5 && index < 200; index++) {
                    // An IDR access unit (type 19) after its parameter sets, then trailing pictures (type 1)
                    var key = index % 30 == 0;
                    var slice = new byte[200];
                    Arrays.fill(slice, (byte) 0x5A);
                    slice[0] = (byte) (key ? 0x26 : 0x02);
                    slice[1] = 0x01;
                    slice[2] = (byte) (key ? 0xA0 : 0xC0);
                    var unit = new ByteArrayOutputStream();
                    if (key) {
                        for (var set : new byte[][]{VPS, SPS, PPS}) {
                            unit.writeBytes(START);
                            unit.writeBytes(set);
                        }
                    }
                    unit.writeBytes(START);
                    unit.writeBytes(slice);
                    var payload = unit.toByteArray();
                    try {
                        camera.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(payload), index * 3000L, key)
                                .withCodec(H265));
                    } catch (RuntimeException exception) {
                        refused++;
                    }
                    if (frames.next(Duration.ofMillis(30)).isPresent()) {
                        received++;
                    }
                }
            }
            assertTrue(received >= 5, "frames received: " + received + ", writes refused: " + refused);
        }
    }
}
