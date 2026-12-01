package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.OptionalLong;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A renegotiation whose answer drops a simulcast layer leaves the sender with the layers that remain;
/// `LocalTrack.targetBitrate()` then reads the first of those, not the last target of the dropped layer.
@DisplayName("target bitrate of a simulcast layer a renegotiation dropped")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class DroppedLayerTargetTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer(RemoteTrackMode mode) {
        return PeerConnection.create(Configuration.builder()
                .remoteTrackMode(mode)
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    private static void negotiate(PeerConnection offerer, PeerConnection answerer, boolean dropQ)
            throws InterruptedException {
        offerer.setLocalDescription(offerer.createOffer());
        assertTrue(offerer.awaitIceGatheringComplete(TIMEOUT));
        answerer.setRemoteDescription(offerer.localDescription().orElseThrow());
        answerer.setLocalDescription(answerer.createAnswer());
        assertTrue(answerer.awaitIceGatheringComplete(TIMEOUT));
        var answer = answerer.localDescription().orElseThrow().sdp();
        if (dropQ) {
            var munged = answer.lines().filter(line -> !line.startsWith("a=rid:q "))
                    .map(line -> line.startsWith("a=simulcast:") ? line.replace("q;", "") : line)
                    .collect(Collectors.joining("\r\n", "", "\r\n"));
            assertTrue(!munged.equals(answer), "the answer has no q layer to drop:\n" + answer);
            answer = munged;
        }
        offerer.setRemoteDescription(JsepDescription.answer(answer));
    }

    @Test
    @DisplayName("targetBitrate() follows the first remaining encoding")
    void firstRemaining() throws Exception {
        var track = LocalTrack.video("cam");
        var stop = new AtomicBoolean();
        var writer = Thread.ofVirtual().start(() -> {
            var payload = new byte[1000];
            for (var index = 0; !stop.get(); index++) {
                for (var rid : List.of("q", "h", "f")) {
                    try {
                        track.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(payload.clone()), index * 3000L,
                                index % 60 == 0), rid);
                    } catch (IllegalStateException ended) {
                        return;
                    }
                }
                try {
                    Thread.sleep(20);
                } catch (InterruptedException exception) {
                    return;
                }
            }
        });
        var a = peer(RemoteTrackMode.JITTER_BUFFERED);
        // A receiver that forwards packets, as an SFU does, takes the simulcast layers
        var b = peer(RemoteTrackMode.RAW_PACKETS);
        try {
            var transceiver = a.addTransceiver(track, TransceiverInit.builder()
                    .direction(TransceiverDirection.SENDONLY)
                    .sendEncodings(List.of(Encoding.ofRid("q"), Encoding.ofRid("h"), Encoding.ofRid("f")))
                    .build());
            var sender = transceiver.sender();
            negotiate(a, b, false);
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (track.targetBitrate("q").isEmpty() || track.targetBitrate("h").isEmpty()) {
                assertTrue(System.nanoTime() < deadline, "the layers never got a target");
                Thread.sleep(10);
            }
            negotiate(a, b, true);
            assertEquals(List.of("h", "f"), sender.getParameters().encodings().stream()
                    .map(encoding -> encoding.rid().orElseThrow()).toList());
            Thread.sleep(2000);
            assertEquals(track.targetBitrate("h"), track.targetBitrate(),
                    "targetBitrate() reads a layer the sender no longer has");
            assertEquals(OptionalLong.empty(), track.targetBitrate("q"), "the dropped layer keeps a target");
        } finally {
            stop.set(true);
            a.close();
            b.close();
            writer.join(2000);
        }
    }
}
