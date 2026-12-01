package com.github.auties00.parley.peer;

import com.github.auties00.parley.ice.IceTransportState;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/// Covers the webrtc-pc playout task, which keeps playing queued tones while the "determine if DTMF can be sent"
/// check fails for a moment: that check gates only `insertDTMF`.
@DisplayName("DTMF playout across transient state")
class DtmfTransientStateTest {
    @Test
    @DisplayName("keeps playing the queued tones while the connection is briefly disconnected")
    void disconnected() throws InterruptedException {
        var a = peer();
        var sender = a.pc().addTrack(LocalTrack.audio("mic"), List.of());
        negotiate(a, peer());
        Peers.connected(a);
        var played = playAll(sender, tone -> {
            if (tone == '1') {
                for (var transport : a.backend().last().transports()) {
                    a.backend().listener.onIceState(transport.id(), IceTransportState.DISCONNECTED);
                }
                assertEquals(PeerConnectionState.DISCONNECTED, a.pc().connectionState());
            }
        });
        assertEquals(List.of('1', '2', '3'), played);
    }

    @Test
    @DisplayName("keeps playing the queued tones after the first encoding is set inactive")
    void inactiveEncoding() throws InterruptedException {
        var a = peer();
        var sender = a.pc().addTrack(LocalTrack.audio("mic"), List.of());
        negotiate(a, peer());
        Peers.connected(a);
        var played = playAll(sender, tone -> {
            if (tone == '1') {
                var parameters = sender.getParameters();
                sender.setParameters(parameters.withEncodings(parameters.encodings().stream()
                        .map(encoding -> encoding.withActive(false)).toList()));
            }
        });
        assertEquals(List.of('1', '2', '3'), played);
    }

    /// Queues `123` on `sender`, runs `during` as each tone plays, and returns the tones the sink played once the
    /// final tone change arrives.
    private static List<Character> playAll(RtpSender sender, Consumer<Character> during) throws InterruptedException {
        var dtmf = sender.dtmf().orElseThrow();
        var played = Collections.synchronizedList(new ArrayList<Character>());
        dtmf.setSink((tone, duration) -> {
            during.accept(tone);
            played.add(tone);
        });
        try (var events = dtmf.events()) {
            dtmf.insertDtmf("123", Duration.ofMillis(40), Duration.ofMillis(30));
            var changes = new ArrayList<DtmfSender.ToneChange>();
            while (true) {
                var change = events.next(Duration.ofSeconds(5));
                assertFalse(change.isEmpty(), "no final tone change");
                changes.add(change.get());
                if (change.get().tone().isEmpty()) {
                    break;
                }
            }
            assertEquals(List.of(new DtmfSender.ToneChange(Optional.of('1')), new DtmfSender.ToneChange(Optional.of('2')),
                    new DtmfSender.ToneChange(Optional.of('3')), new DtmfSender.ToneChange(Optional.empty())), changes);
        }
        assertEquals("", dtmf.toneBuffer());
        return List.copyOf(played);
    }
}
