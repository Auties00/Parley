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
import java.util.function.UnaryOperator;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// An `a=rid ... recv max-br=` restriction of one answer caps its layer for that negotiation only: once a later
/// answer drops the restriction, the layer is back to the encoding the application set, which had no `maxBitrate`.
@DisplayName("a=rid restriction lifted by a later answer")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class RidRestrictionLiftTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);
    private static final long RESTRICTED = 100_000;

    private static PeerConnection peer(RemoteTrackMode mode) {
        return PeerConnection.create(Configuration.builder()
                .remoteTrackMode(mode)
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    private static void negotiate(PeerConnection offerer, PeerConnection answerer, UnaryOperator<String> munge)
            throws InterruptedException {
        offerer.setLocalDescription(offerer.createOffer());
        assertTrue(offerer.awaitIceGatheringComplete(TIMEOUT));
        answerer.setRemoteDescription(offerer.localDescription().orElseThrow());
        answerer.setLocalDescription(answerer.createAnswer());
        assertTrue(answerer.awaitIceGatheringComplete(TIMEOUT));
        offerer.setRemoteDescription(JsepDescription.answer(munge.apply(answerer.localDescription().orElseThrow()
                .sdp())));
    }

    private static OptionalLong own(RtpSender sender, String rid) {
        return sender.getParameters().encodings().stream().filter(encoding -> encoding.rid().orElseThrow()
                .equals(rid)).findFirst().orElseThrow().maxBitrate();
    }

    private static OptionalLong sent(RtpSender sender, String rid) {
        return sender.currentLayers().stream().filter(layer -> layer.rid().orElseThrow().equals(rid)).findFirst()
                .orElseThrow().encoding().maxBitrate();
    }

    @Test
    @DisplayName("the max-br of an earlier answer no longer caps the layer")
    void lifted() throws Exception {
        var track = LocalTrack.video("cam");
        var stop = new AtomicBoolean();
        var writer = Thread.ofVirtual().start(() -> {
            var payload = new byte[1000];
            for (var index = 0; !stop.get(); index++) {
                for (var rid : List.of("l", "h")) {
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
            var sender = a.addTransceiver(track, TransceiverInit.builder()
                    .direction(TransceiverDirection.SENDONLY)
                    .sendEncodings(List.of(Encoding.ofRid("l").withScaleResolutionDownBy(2), Encoding.ofRid("h")))
                    .build()).sender();
            negotiate(a, b, sdp -> {
                var munged = sdp.lines().map(line -> line.equals("a=rid:h recv")
                        ? line + " max-br=" + RESTRICTED : line).collect(Collectors.joining("\r\n", "", "\r\n"));
                assertTrue(!munged.equals(sdp), "the answer has no a=rid:h recv line:\n" + sdp);
                return munged;
            });
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            assertEquals(OptionalLong.of(RESTRICTED), sent(sender, "h"), "the answer's restriction caps the layer");
            assertEquals(OptionalLong.empty(), own(sender, "h"), "the restriction is not the application's");
            negotiate(a, b, UnaryOperator.identity());
            assertEquals(OptionalLong.empty(), own(sender, "h"),
                    "the restriction of the earlier answer stayed in the sender's encoding");
            assertEquals(OptionalLong.empty(), sent(sender, "h"), "the restriction of the earlier answer still caps");
        } finally {
            stop.set(true);
            a.close();
            b.close();
            writer.join(2000);
        }
    }
}
