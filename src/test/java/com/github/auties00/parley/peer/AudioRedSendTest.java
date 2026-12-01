package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.payload.PacketizerConfig;
import com.github.auties00.parley.stats.InboundRtpStreamStats;
import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Audio RED (RFC 2198) on a live loopback connection: a sender wraps its audio in RED only when the peer lists RED
/// before the codec sent, as a browser does, so a RED both sides merely accept costs no bandwidth.
@DisplayName("audio RED sending")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class AudioRedSendTest {
    /// How long a step may take.
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    /// The size of every Opus frame written, so plain Opus packets carry exactly this many payload bytes.
    private static final int FRAME_BYTES = 4;

    /// {@return a connection gathering loopback UDP candidates only}
    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    @ParameterizedTest(name = "answerer prefers RED: {0}")
    @ValueSource(booleans = {false, true})
    @DisplayName("sends RED only when the answer lists it before Opus")
    void redOnlyWhenPreferred(boolean answererPrefersRed) throws Exception {
        try (var sender = peer(); var receiver = peer()) {
            var mic = LocalTrack.audio("mic");
            sender.addTransceiver(mic, TransceiverInit.of(TransceiverDirection.SENDONLY));
            sender.setLocalDescription(sender.createOffer());
            assertTrue(sender.awaitIceGatheringComplete(TIMEOUT));
            receiver.setRemoteDescription(sender.localDescription().orElseThrow());
            if (answererPrefersRed) {
                var codecs = new ArrayList<>(RtpReceiver.getCapabilities(MediaKind.AUDIO).codecs());
                var red = codecs.stream().filter(codec -> codec.mimeType().equalsIgnoreCase("audio/red"))
                        .findFirst().orElseThrow();
                codecs.remove(red);
                codecs.addFirst(red);
                receiver.getTransceivers().getFirst().setCodecPreferences(codecs);
            }
            receiver.setLocalDescription(receiver.createAnswer());
            assertTrue(receiver.awaitIceGatheringComplete(TIMEOUT));
            sender.setRemoteDescription(receiver.localDescription().orElseThrow());
            assertTrue(sender.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (!mic.isSending() && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            for (var index = 0; index < 20; index++) {
                mic.write(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(new byte[]{(byte) 0xF8, 1, 2, 3}),
                        index * 960L, true).withCodec(Codec.opus()));
                Thread.sleep(20);
            }
            OutboundRtpStreamStats outbound = null;
            for (var attempt = 0; attempt < 100; attempt++) {
                outbound = sender.getStats().all(OutboundRtpStreamStats.class).getFirst();
                if (outbound.packetsSent() >= 20) {
                    break;
                }
                Thread.sleep(20);
            }
            assertEquals(20, outbound.packetsSent());
            var perPacket = (double) outbound.bytesSent() / outbound.packetsSent();
            if (answererPrefersRed) {
                assertTrue(perPacket > FRAME_BYTES, "RED adds a header and a redundant copy: " + perPacket);
            } else {
                assertEquals(FRAME_BYTES, perPacket, 1e-9, "RED listed after Opus is accepted, not sent");
            }
        }
    }

    @ParameterizedTest(name = "{0} bytes")
    @ValueSource(ints = {720, 1020, 1276})
    @DisplayName("delivers every large frame when RED is preferred, leaving out redundancy that would not fit")
    void largeFramesWithRed(int size) throws Exception {
        try (var sender = peer(); var receiver = peer()) {
            var mic = LocalTrack.audio("mic");
            sender.addTransceiver(mic, TransceiverInit.of(TransceiverDirection.SENDONLY));
            sender.setLocalDescription(sender.createOffer());
            assertTrue(sender.awaitIceGatheringComplete(TIMEOUT));
            receiver.setRemoteDescription(sender.localDescription().orElseThrow());
            var codecs = new ArrayList<>(RtpReceiver.getCapabilities(MediaKind.AUDIO).codecs());
            var red = codecs.stream().filter(codec -> codec.mimeType().equalsIgnoreCase("audio/red"))
                    .findFirst().orElseThrow();
            codecs.remove(red);
            codecs.addFirst(red);
            receiver.getTransceivers().getFirst().setCodecPreferences(codecs);
            receiver.setLocalDescription(receiver.createAnswer());
            assertTrue(receiver.awaitIceGatheringComplete(TIMEOUT));
            sender.setRemoteDescription(receiver.localDescription().orElseThrow());
            assertTrue(sender.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            // The receiver counts every packet only once its own side of the handshake is done
            assertTrue(receiver.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (!mic.isSending() && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            var frames = 20;
            for (var index = 0; index < frames; index++) {
                var data = new byte[size];
                data[0] = (byte) 0xFC;
                data[1] = (byte) index;
                mic.write(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(data), index * 960L, true)
                        .withCodec(Codec.opus()));
                Thread.sleep(20);
            }
            InboundRtpStreamStats inbound = null;
            for (var attempt = 0; attempt < 200; attempt++) {
                var all = receiver.getStats().all(InboundRtpStreamStats.class);
                inbound = all.isEmpty() ? null : all.getFirst();
                if (inbound != null && inbound.packetsReceived() >= frames) {
                    break;
                }
                Thread.sleep(20);
            }
            var outbound = sender.getStats().all(OutboundRtpStreamStats.class).getFirst();
            assertEquals(frames, outbound.packetsSent());
            assertTrue(inbound != null, "the receiver reports the stream");
            assertEquals(frames, inbound.packetsReceived(), "every packet reaches the receiver");
            assertTrue(outbound.bytesSent() <= (long) frames * PacketizerConfig.AUDIO_PAYLOAD_SIZE,
                    "every RED payload stays within the largest audio payload: " + outbound.bytesSent());
        }
    }
}
