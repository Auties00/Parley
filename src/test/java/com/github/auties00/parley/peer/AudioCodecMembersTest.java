package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.stats.InboundRtpStreamStats;
import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Optional;
import java.util.OptionalDouble;
import java.util.OptionalLong;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// webrtc-stats says of `RTCOutboundRtpStreamStats` `encoderImplementation`, `totalEncodeTime` and `qpSum`, and of
/// `RTCInboundRtpStreamStats` `decoderImplementation`, that each "MUST NOT exist for audio". An application that names
/// its Opus encoder and decoder and reports its encode times, as it does for video, gets them in the audio streams'
/// statistics.
@DisplayName("codec members of audio RTP stream statistics")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class AudioCodecMembersTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    @Test
    @DisplayName("leave out the encoder and decoder members for audio")
    void absentForAudio() throws Exception {
        try (var sender = peer(); var receiver = peer()) {
            var mic = LocalTrack.audio("mic");
            mic.setEncoderImplementation("libopus");
            sender.addTransceiver(mic, TransceiverInit.of(TransceiverDirection.SENDONLY));
            sender.setLocalDescription(sender.createOffer());
            assertTrue(sender.awaitIceGatheringComplete(TIMEOUT));
            receiver.setRemoteDescription(sender.localDescription().orElseThrow());
            receiver.getTransceivers().getFirst().receiver().track().setDecoderImplementation("libopus");
            receiver.setLocalDescription(receiver.createAnswer());
            assertTrue(receiver.awaitIceGatheringComplete(TIMEOUT));
            sender.setRemoteDescription(receiver.localDescription().orElseThrow());
            assertTrue(sender.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            assertTrue(receiver.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (!mic.isSending() && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            for (var index = 0; index < 20; index++) {
                mic.write(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(new byte[]{(byte) 0xF8, 1, 2, 3}),
                        index * 960L, true).withCodec(Codec.opus()));
                mic.reportEncoded(CodecReport.of(true, Duration.ofMillis(1)).withQp(20));
                Thread.sleep(20);
            }
            InboundRtpStreamStats inbound = null;
            for (var attempt = 0; attempt < 200 && inbound == null; attempt++) {
                var all = receiver.getStats().all(InboundRtpStreamStats.class);
                inbound = all.isEmpty() || all.getFirst().packetsReceived() == 0 ? null : all.getFirst();
                Thread.sleep(20);
            }
            assertTrue(inbound != null, "the receiver reports the stream");
            var outbound = sender.getStats().all(OutboundRtpStreamStats.class).getFirst();
            assertEquals(MediaKind.AUDIO, outbound.kind());
            var received = inbound;
            assertAll(
                    () -> assertEquals(Optional.empty(), outbound.encoderImplementation(),
                            "outbound-rtp encoderImplementation of an audio stream"),
                    () -> assertEquals(OptionalDouble.empty(), outbound.totalEncodeTime(),
                            "outbound-rtp totalEncodeTime of an audio stream"),
                    () -> assertEquals(OptionalLong.empty(), outbound.qpSum(),
                            "outbound-rtp qpSum of an audio stream"),
                    () -> assertEquals(Optional.empty(), received.decoderImplementation(),
                            "inbound-rtp decoderImplementation of an audio stream"));
        }
    }
}
