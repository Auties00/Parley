package com.github.auties00.parley.it;

import com.github.auties00.parley.datachannel.SctpTransportState;
import com.github.auties00.parley.peer.JsepDescription;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Optional;

import static com.github.auties00.parley.it.Loopback.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers `RTCPeerConnection.sctp` between an offer and its answer: webrtc-pc creates the SCTP transport, connecting,
/// when an offer that describes an SCTP association is applied, and a rollback restores the stable one.
@DisplayName("SCTP transport before the answer")
class SctpBeforeAnswerTest {
    @Test
    @DisplayName("is present and connecting once a local offer with a data section applies, and stays the same object")
    void localOffer() throws Exception {
        try (var a = peer(); var b = peer()) {
            var channel = a.pc.createDataChannel("x");
            assertTrue(a.pc.sctp().isEmpty(), "no description proposes a data section yet");
            a.pc.setLocalDescription(a.pc.createOffer());
            var proposed = a.pc.sctp().orElseThrow();
            assertEquals(SctpTransportState.CONNECTING, proposed.state());
            assertTrue(proposed.maxMessageSize() > 0);
            try (var states = proposed.events()) {
                var offer = a.gatheredDescription();
                b.pc.setRemoteDescription(offer);
                b.pc.setLocalDescription(b.pc.createAnswer());
                a.pc.setRemoteDescription(b.gatheredDescription());
                assertTrue(channel.awaitOpen(Loopback.TIMEOUT), "the channel opens");
                assertSame(proposed, a.pc.sctp().orElseThrow(), "the transport the offer created is kept");
                var last = Optional.<SctpTransportState>empty();
                var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
                while (last.filter(SctpTransportState.CONNECTED::equals).isEmpty() && System.nanoTime() < deadline) {
                    var next = states.next(Duration.ofMillis(200));
                    if (next.isPresent()) {
                        last = next;
                    }
                }
                assertEquals(Optional.of(SctpTransportState.CONNECTED), last);
                assertTrue(b.pc.sctp().isPresent(), "the answerer's transport exists once its answer applies");
            }
        }
    }

    @Test
    @DisplayName("is empty again after the rollback of a first offer with a data section")
    void rollback() {
        try (var a = peer()) {
            a.pc.createDataChannel("x");
            a.pc.setLocalDescription(a.pc.createOffer());
            assertTrue(a.pc.sctp().isPresent());
            a.pc.setLocalDescription(JsepDescription.rollback());
            assertTrue(a.pc.sctp().isEmpty(), "the stable state had no SCTP transport");
        }
    }
}
