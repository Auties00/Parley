package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A sender drops a frame naming another codec than the one its encoding sends. VP9 profile 0 and profile 2 (and
/// H.264 Constrained Baseline and High) are different codecs by [Codec#matches(Codec)], each with its own payload
/// type, so a frame still of the old profile after `setParameters` switched the encoding is dropped.
@DisplayName("a frame of the old codec profile after a codec switch")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class StaleProfileFrameTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    private static long framesSent(PeerConnection pc) {
        return pc.getStats().all(OutboundRtpStreamStats.class).stream()
                .mapToLong(stats -> stats.framesSent().orElse(0)).sum();
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"VP9", "H264"})
    @DisplayName("is dropped, not sent under the new profile's payload type")
    void staleProfile(String name) throws Exception {
        try (var sender = peer(); var receiver = peer()) {
            var camera = LocalTrack.video("cam");
            var transceiver = sender.addTransceiver(camera, TransceiverInit.of(TransceiverDirection.SENDONLY));
            var capabilities = sender.getCapabilities(MediaKind.VIDEO).codecs().stream()
                    .filter(codec -> codec.name().equalsIgnoreCase(name)).toList();
            Codec oldCodec;
            Codec newCodec;
            if (name.equals("VP9")) {
                oldCodec = capabilities.stream().filter(codec -> codec.formatParameters().get("profile-id").equals("0"))
                        .findFirst().orElseThrow();
                newCodec = capabilities.stream().filter(codec -> codec.formatParameters().get("profile-id").equals("2"))
                        .findFirst().orElseThrow();
            } else {
                oldCodec = capabilities.stream().filter(codec -> codec.formatParameters().get("profile-level-id")
                        .equals("42e01f") && codec.formatParameters().get("packetization-mode").equals("1"))
                        .findFirst().orElseThrow();
                newCodec = capabilities.stream().filter(codec -> codec.formatParameters().get("profile-level-id")
                        .equals("64001f") && codec.formatParameters().get("packetization-mode").equals("1"))
                        .findFirst().orElseThrow();
            }
            assertTrue(!oldCodec.matches(newCodec), "the two profiles are different codecs");
            transceiver.setCodecPreferences(List.of(oldCodec, newCodec));
            sender.setLocalDescription(sender.createOffer());
            assertTrue(sender.awaitIceGatheringComplete(TIMEOUT));
            receiver.setRemoteDescription(sender.localDescription().orElseThrow());
            receiver.setLocalDescription(receiver.createAnswer());
            assertTrue(receiver.awaitIceGatheringComplete(TIMEOUT));
            sender.setRemoteDescription(receiver.localDescription().orElseThrow());
            assertTrue(sender.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (!camera.isSending() && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            var rtpSender = transceiver.sender();
            var parameters = rtpSender.getParameters();
            rtpSender.setParameters(parameters.withEncodings(parameters.encodings().stream()
                    .map(encoding -> encoding.withCodec(newCodec)).toList()));
            var data = name.equals("VP9") ? new byte[]{(byte) 0x82, 0x49, (byte) 0x83, 0x42, 0, 1, 2, 3}
                    : new byte[]{0, 0, 0, 1, 0x65, (byte) 0x88, 0, 1, 2, 3};
            // The encoder has not followed the switch yet: the frame is still of the old profile
            camera.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(data), 0, true).withCodec(oldCodec));
            Thread.sleep(300);
            assertEquals(1, camera.framesDropped(),
                    "the frame of " + oldCodec + " was not dropped by a sender now sending " + newCodec
                            + "; frames sent: " + framesSent(sender));
        }
    }
}
