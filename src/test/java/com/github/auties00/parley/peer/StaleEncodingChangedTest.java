package com.github.auties00.parley.peer;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The encodings a track's encoder last heard of through `LocalTrackEvent.EncodingChanged` are the sender's current
/// ones when the send pipeline is wired after a `setParameters` that followed the negotiation.
@DisplayName("EncodingChanged when the send pipeline is wired")
@Timeout(value = 180, unit = TimeUnit.SECONDS)
class StaleEncodingChangedTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    private static void negotiate(PeerConnection offerer, PeerConnection answerer) throws Exception {
        offerer.setLocalDescription(offerer.createOffer());
        assertTrue(offerer.awaitIceGatheringComplete(TIMEOUT));
        answerer.setRemoteDescription(offerer.localDescription().orElseThrow());
        answerer.setLocalDescription(answerer.createAnswer());
        assertTrue(answerer.awaitIceGatheringComplete(TIMEOUT));
        offerer.setRemoteDescription(answerer.localDescription().orElseThrow());
    }

    private static void setBitrate(RtpSender sender, long bitrate) {
        while (true) {
            try {
                var parameters = sender.getParameters();
                sender.setParameters(parameters.withEncodings(parameters.encodings().stream()
                        .map(encoding -> encoding.withMaxBitrate(bitrate)).toList()));
                return;
            } catch (InvalidModificationException | InvalidStateException stale) {
                // an applied answer forgets the last getParameters result
            }
        }
    }

    @Test
    @DisplayName("a setParameters made before the transport connects is the last encoding announced")
    void beforeConnected() throws Exception {
        var track = LocalTrack.video("cam");
        var last = new ConcurrentHashMap<String, LocalTrackEvent.EncodingChanged>();
        track.addListener(event -> {
            if (event instanceof LocalTrackEvent.EncodingChanged change) {
                last.put(change.rid().orElse(""), change);
            }
        });
        var a = peer();
        var b = peer();
        try {
            var sender = a.addTrack(track, "s");
            negotiate(a, b);
            // The DTLS handshake has not keyed the transport yet, so the pipeline is wired after this change
            var parameters = sender.getParameters();
            var lowered = parameters.encodings().getFirst().withMaxBitrate(123_000).withMaxFramerate(7);
            sender.setParameters(parameters.withEncodings(List.of(lowered)));
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            Thread.sleep(1000);
            var current = sender.getParameters().encodings().getFirst();
            assertEquals(lowered, current);
            var heard = last.get("");
            assertNotNull(heard, "no EncodingChanged event");
            assertEquals(current, heard.encoding(), "the encoder was last told a stale encoding");
        } finally {
            a.close();
            b.close();
        }
    }

    @Test
    @DisplayName("a setParameters racing a renegotiation is the last encoding announced")
    void whileRenegotiating() throws Exception {
        var configuration = Configuration.builder().loopbackCandidates(true).tcpCandidates(false).build();
        try (var a = PeerConnection.create(configuration); var b = PeerConnection.create(configuration)) {
            var track = LocalTrack.video("cam");
            var sender = a.addTrack(track, "stream");
            negotiate(a, b);
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT), "not connected");
            try (var events = track.events()) {
                for (var round = 0; round < 2_000; round++) {
                    var negotiator = Thread.ofPlatform().start(() -> {
                        var offerer = ThreadLocalRandom.current().nextBoolean() ? a : b;
                        try {
                            negotiate(offerer, offerer == a ? b : a);
                        } catch (Exception exception) {
                            throw new RuntimeException(exception);
                        }
                    });
                    Thread.sleep(ThreadLocalRandom.current().nextInt(3));
                    setBitrate(sender, 200_000L + round);
                    negotiator.join();
                    LocalTrackEvent.EncodingChanged last = null;
                    Optional<LocalTrackEvent> next;
                    while ((next = events.next(Duration.ZERO)).isPresent()) {
                        if (next.get() instanceof LocalTrackEvent.EncodingChanged changed) {
                            last = changed;
                        }
                    }
                    if (last == null) {
                        continue;
                    }
                    var kept = sender.getParameters().encodings().getFirst().maxBitrate();
                    assertEquals(kept, last.encoding().maxBitrate(), "round " + round
                            + ": the track was last told an encoding the sender no longer has");
                }
            }
        }
    }
}
