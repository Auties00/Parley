package com.github.auties00.parley.peer;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.CyclicBarrier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/// Concurrent `RtpSender.setParameters` calls on one sender: the track's last `EncodingChanged`, which the encoder
/// follows, must carry the encodings the sender kept, so each call announces its change in the order it stored it.
class SetParametersEncodingEventRaceTest {
    private static final int ROUNDS = 20_000;

    /// Sets the max bitrate of every encoding, taking a fresh `getParameters()` until no other thread's call
    /// invalidates it.
    private static void setBitrate(RtpSender sender, long bitrate) {
        while (true) {
            try {
                var parameters = sender.getParameters();
                sender.setParameters(parameters.withEncodings(parameters.encodings().stream()
                        .map(encoding -> encoding.withMaxBitrate(bitrate)).toList()));
                return;
            } catch (InvalidModificationException | InvalidStateException stale) {
                // the other thread's getParameters replaced the transaction id
            }
        }
    }

    @Test
    @DisplayName("the last EncodingChanged a track raised carries the parameters its sender keeps after concurrent setParameters")
    void lastEventMatchesSender() throws Exception {
        try (var connection = PeerConnection.create(Configuration.builder().build())) {
            var track = LocalTrack.video("cam");
            var sender = connection.addTrack(track, "stream");
            try (var events = track.events()) {
                for (var round = 0; round < ROUNDS; round++) {
                    var first = 100_000L + 2L * round;
                    var second = first + 1;
                    var barrier = new CyclicBarrier(2);
                    var other = Thread.ofPlatform().start(() -> {
                        try {
                            barrier.await();
                        } catch (Exception exception) {
                            throw new RuntimeException(exception);
                        }
                        setBitrate(sender, second);
                    });
                    barrier.await();
                    setBitrate(sender, first);
                    other.join();
                    LocalTrackEvent.EncodingChanged last = null;
                    Optional<LocalTrackEvent> next;
                    while ((next = events.next(Duration.ZERO)).isPresent()) {
                        if (next.get() instanceof LocalTrackEvent.EncodingChanged changed) {
                            last = changed;
                        }
                    }
                    assertNotNull(last, "round " + round + ": no EncodingChanged");
                    var kept = sender.getParameters().encodings().getFirst().maxBitrate();
                    assertEquals(kept, last.encoding().maxBitrate(), "round " + round
                            + ": the track's last EncodingChanged disagrees with the sender's parameters");
                }
            }
        }
    }
}
