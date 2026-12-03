package com.github.auties00.parley.it;

import com.github.auties00.parley.peer.Bitrates;
import com.github.auties00.parley.peer.Encoding;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.RemoteTrack;
import com.github.auties00.parley.peer.RemoteTrackMode;
import com.github.auties00.parley.peer.RtpSender;
import com.github.auties00.parley.peer.TransceiverDirection;
import com.github.auties00.parley.peer.TransceiverInit;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static com.github.auties00.parley.it.Loopback.connect;
import static com.github.auties00.parley.it.Loopback.peer;
import static com.github.auties00.parley.it.PeerConnectionScenariosTest.videoWriter;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// What `setParameters` does on the wire of two loopback peers sending three simulcast layers: a paused layer stops
/// sending, once the packets paced before the pause are out, while the others go on, every layer gets a share of the target without a `maxBitrate`, and a layer's
/// `maxBitrate` caps the target congestion control gives its encoder.
@DisplayName("send parameters on the wire")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class SendParametersWireTest {
    /// {@return the transceiver init of three simulcast layers, `h` at full resolution}
    private static TransceiverInit simulcast() {
        return TransceiverInit.builder()
                .direction(TransceiverDirection.SENDONLY)
                .sendEncodings(List.of(Encoding.ofRid("h"), Encoding.ofRid("m").withScaleResolutionDownBy(2),
                        Encoding.ofRid("l").withScaleResolutionDownBy(4)))
                .build();
    }

    /// {@return the packets received per rid over `window`}
    private static Map<String, Integer> packetsPerRid(RemoteTrack remote, Duration window)
            throws InterruptedException {
        var counts = new HashMap<String, Integer>();
        try (var packets = remote.packets()) {
            var deadline = System.nanoTime() + window.toNanos();
            while (System.nanoTime() < deadline) {
                packets.next(Duration.ofMillis(50))
                        .ifPresent(packet -> counts.merge(packet.rid().orElse("?"), 1, Integer::sum));
            }
        }
        return counts;
    }

    /// {@return the packets received per rid until `rid` has `count` of them, or until [Loopback#TIMEOUT]}
    private static Map<String, Integer> awaitPackets(RemoteTrack remote, String rid, int count)
            throws InterruptedException {
        var counts = new HashMap<String, Integer>();
        var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
        while (counts.getOrDefault(rid, 0) < count && System.nanoTime() < deadline) {
            packetsPerRid(remote, Duration.ofMillis(250)).forEach((key, value) -> counts.merge(key, value, Integer::sum));
        }
        return counts;
    }

    /// Replaces the encoding named `rid` with what `change` makes of it.
    private static void change(RtpSender sender, String rid, java.util.function.UnaryOperator<Encoding> change) {
        var parameters = sender.getParameters();
        sender.setParameters(parameters.withEncodings(parameters.encodings().stream()
                .map(encoding -> encoding.rid().orElseThrow().equals(rid) ? change.apply(encoding) : encoding)
                .toList()));
    }

    @Test
    @DisplayName("stops sending a layer set inactive mid-call and keeps sending the others, until it is active again")
    void inactiveLayer() throws Exception {
        try (var a = peer(); var b = peer(builder -> builder.remoteTrackMode(RemoteTrackMode.RAW_PACKETS))) {
            var track = LocalTrack.video("cam");
            var sender = a.pc.addTransceiver(track, simulcast()).sender();
            connect(a, b);
            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            try (var _ = videoWriter(track, 1500, List.of("h", "m", "l"))) {
                var before = awaitPackets(remote, "m", 10);
                assertTrue(before.getOrDefault("m", 0) >= 10, "packets per rid before: " + before);
                change(sender, "m", encoding -> encoding.withActive(false));
                // The packets of m paced before the pause still go out; under load that tail lasts longer
                var settle = System.nanoTime() + Loopback.TIMEOUT.toNanos();
                while (packetsPerRid(remote, Duration.ofMillis(250)).getOrDefault("m", 0) > 0
                        && System.nanoTime() < settle) {
                    Thread.yield();
                }
                var paused = packetsPerRid(remote, Duration.ofMillis(1500));
                assertEquals(0, paused.getOrDefault("m", 0), "packets per rid while m is paused: " + paused);
                assertTrue(paused.getOrDefault("h", 0) >= 10 && paused.getOrDefault("l", 0) >= 10,
                        "the other layers go on: " + paused);
                change(sender, "m", encoding -> encoding.withActive(true));
                var resumed = awaitPackets(remote, "m", 10);
                assertTrue(resumed.getOrDefault("m", 0) >= 10, "packets per rid once m resumes: " + resumed);
            }
        }
    }

    @Test
    @DisplayName("caps the target bitrate of a layer at the maxBitrate set mid-call")
    void maxBitrate() throws Exception {
        // A 2 Mbit/s maximum gives l 125 kbit/s and m 500 kbit/s, so h is enabled at a target a loaded loopback
        // reaches at once instead of after the controller ramps past 3 Mbit/s
        try (var a = peer(builder -> builder.bitrates(new Bitrates(30_000, 1_000_000, 2_000_000)));
             var b = peer(builder -> builder.remoteTrackMode(RemoteTrackMode.RAW_PACKETS))) {
            var track = LocalTrack.video("cam");
            var sender = a.pc.addTransceiver(track, simulcast()).sender();
            connect(a, b);
            b.await(PeerConnectionEvent.Track.class, event -> true);
            try (var _ = videoWriter(track, 1500, List.of("h", "m", "l"))) {
                var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
                // One allocation updates the layers one at a time, so h may hold its target before m and l do
                while ((track.targetBitrate("h").orElse(0) <= 200_000 || track.targetBitrate("m").isEmpty()
                        || track.targetBitrate("l").isEmpty()) && System.nanoTime() < deadline) {
                    Thread.sleep(50);
                }
                var targets = "h " + track.targetBitrate("h") + " m " + track.targetBitrate("m") + " l "
                        + track.targetBitrate("l");
                // without maxBitrate a smaller layer must not absorb the whole target and starve the larger ones
                assertTrue(track.targetBitrate("h").orElse(0) > 200_000, "targets before the cap: " + targets);
                assertTrue(track.targetBitrate("m").orElse(0) > 0, "targets before the cap: " + targets);
                var cap = 150_000L;
                change(sender, "h", encoding -> encoding.withMaxBitrate(cap));
                deadline = System.nanoTime() + Duration.ofSeconds(2).toNanos();
                while (track.targetBitrate("h").orElse(Long.MAX_VALUE) > cap && System.nanoTime() < deadline) {
                    Thread.sleep(20);
                }
                for (var sample = 0; sample < 40; sample++) {
                    var target = track.targetBitrate("h").orElse(0);
                    assertTrue(target <= cap, "the target of h is " + target + " under a " + cap + " cap");
                    Thread.sleep(50);
                }
            }
        }
    }
}
