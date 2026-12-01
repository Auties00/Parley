package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.payload.PacketizerConfig;
import com.github.auties00.parley.stats.InboundRtpStreamStats;
import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Large audio frames on a live loopback connection: an audio frame is never split across RTP packets, so a sender
/// carries every legal single-frame Opus packet (up to 1276 bytes, 20 ms at 510 kbit/s) whole, refuses a larger frame
/// at the write, and counts a frame a payload format cannot carry as dropped instead of reporting it sent.
@DisplayName("audio payload size")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class AudioPayloadSizeTest {
    /// How long a step may take.
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    /// The frames each test writes.
    private static final int FRAMES = 20;

    /// {@return a connection gathering loopback UDP candidates only}
    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    /// Connects `sender`, sending `track`, to `receiver` and waits until both are connected and the track sends: the
    /// sender can finish its handshake before the receiver installs its keys, and a packet sent then is not received.
    private static void connect(PeerConnection sender, PeerConnection receiver, LocalTrack track) throws Exception {
        sender.addTransceiver(track, TransceiverInit.of(TransceiverDirection.SENDONLY));
        sender.setLocalDescription(sender.createOffer());
        assertTrue(sender.awaitIceGatheringComplete(TIMEOUT));
        receiver.setRemoteDescription(sender.localDescription().orElseThrow());
        receiver.setLocalDescription(receiver.createAnswer());
        assertTrue(receiver.awaitIceGatheringComplete(TIMEOUT));
        sender.setRemoteDescription(receiver.localDescription().orElseThrow());
        assertTrue(sender.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
        assertTrue(receiver.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (!track.isSending() && System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
        assertTrue(track.isSending());
    }

    /// {@return an Opus packet of `size` bytes: a TOC byte for one 20 ms CELT fullband frame and its data}
    private static ByteBuffer opusPacket(int size) {
        var data = new byte[size];
        data[0] = (byte) 0xFC;
        for (var index = 1; index < size; index++) {
            data[index] = (byte) index;
        }
        return ByteBuffer.wrap(data);
    }

    @ParameterizedTest(name = "{0} bytes")
    @ValueSource(ints = {1101, 1200, 1276, PacketizerConfig.AUDIO_PAYLOAD_SIZE})
    @DisplayName("sends Opus frames larger than the video fragment size whole, and the peer receives them")
    void largeOpusFramesArrive(int size) throws Exception {
        try (var sender = peer(); var receiver = peer()) {
            var mic = LocalTrack.audio("mic");
            connect(sender, receiver, mic);
            for (var index = 0; index < FRAMES; index++) {
                mic.write(EncodedFrame.of(MediaKind.AUDIO, opusPacket(size), index * 960L, false)
                        .withCodec(Codec.opus()));
                Thread.sleep(20);
            }
            InboundRtpStreamStats inbound = null;
            for (var attempt = 0; attempt < 200; attempt++) {
                var all = receiver.getStats().all(InboundRtpStreamStats.class);
                inbound = all.isEmpty() ? null : all.getFirst();
                if (inbound != null && inbound.packetsReceived() >= FRAMES) {
                    break;
                }
                Thread.sleep(20);
            }
            var outbound = sender.getStats().all(OutboundRtpStreamStats.class).getFirst();
            assertEquals(FRAMES, outbound.packetsSent(), "every frame leaves in one packet");
            assertEquals((long) FRAMES * size, outbound.bytesSent());
            assertTrue(inbound != null, "the receiver reports the stream");
            assertEquals(FRAMES, inbound.packetsReceived());
            assertEquals((long) FRAMES * size, inbound.bytesReceived());
            assertEquals(0, mic.framesDropped());
        }
    }

    @Test
    @DisplayName("refuses at the write an audio frame larger than the largest audio payload")
    void oversizedFrameRefused() throws Exception {
        try (var sender = peer(); var receiver = peer()) {
            var mic = LocalTrack.audio("mic");
            connect(sender, receiver, mic);
            var oversized = EncodedFrame.of(MediaKind.AUDIO, opusPacket(PacketizerConfig.AUDIO_PAYLOAD_SIZE + 1),
                    0, false).withCodec(Codec.opus());
            assertThrows(IllegalArgumentException.class, () -> mic.write(oversized));
            assertEquals(0, mic.framesWritten(), "a refused frame is not written");
        }
    }

    @Test
    @DisplayName("counts a frame its sender's payload format cannot carry as dropped")
    void unpacketizableFrameDropped() throws Exception {
        try (var sender = peer(); var receiver = peer()) {
            var camera = LocalTrack.video("camera");
            connect(sender, receiver, camera);
            // No video payload format carries an empty frame
            camera.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.allocate(0), 0, true));
            assertEquals(1, camera.framesWritten());
            assertEquals(1, camera.framesDropped(), "a refused frame is not reported sent");
        }
    }
}
