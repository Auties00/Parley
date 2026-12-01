package com.github.auties00.parley.peer;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/// Covers the `a=tls-id` of an answer: RFC 8842 section 5.3 forbids one in the answer to an offer that has none, as
/// the offers of browsers and of every endpoint that predates the attribute are.
@DisplayName("a=tls-id in answers")
class AnswerTlsIdTest {
    /// {@return the offer of a new peer with a data channel and two audio sections}
    private static String offer() {
        var a = peer();
        a.pc().createDataChannel("chat");
        a.pc().addTrack(LocalTrack.audio("mic"), List.of());
        a.pc().addTrack(LocalTrack.audio("aux"), List.of());
        return a.pc().createOffer().sdp();
    }

    /// {@return how many `a=tls-id` lines each media section of `description` has}
    private static List<Integer> tlsIds(JsepDescription description) {
        return parse(description).media().stream().map(section -> section.attributes("tls-id").size()).toList();
    }

    @Test
    @DisplayName("answers an offer without a=tls-id without one, across a provisional and a final answer and a re-offer")
    void offerWithoutTlsId() {
        var b = peer();
        var legacy = offer().replaceAll("a=tls-id:[^\r\n]*\r\n", "");
        b.pc().setRemoteDescription(JsepDescription.offer(legacy));
        var provisional = b.pc().createAnswer();
        assertEquals(List.of(0, 0, 0), tlsIds(provisional));
        b.pc().setLocalDescription(JsepDescription.pranswer(provisional.sdp()));
        var transport = b.backend().last().transports().getFirst();
        var answer = b.pc().createAnswer();
        assertEquals(List.of(0, 0, 0), tlsIds(answer));
        b.pc().setLocalDescription(answer);
        var applied = b.backend().last().transports().getFirst();
        assertEquals(transport.localTlsId(), applied.localTlsId(), "the transport keeps its value without the line");
        assertFalse(applied.dtlsRestart());
        b.pc().setRemoteDescription(JsepDescription.offer(legacy));
        assertEquals(List.of(0, 0, 0), tlsIds(b.pc().createAnswer()));
    }

    @Test
    @DisplayName("answers an offer with a=tls-id with one in every section")
    void offerWithTlsId() {
        var b = peer();
        b.pc().setRemoteDescription(JsepDescription.offer(offer()));
        assertEquals(List.of(1, 1, 1), tlsIds(b.pc().createAnswer()));
    }
}
