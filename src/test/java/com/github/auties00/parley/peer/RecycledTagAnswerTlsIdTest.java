package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.sdp.SdpAttribute;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Set;
import java.util.stream.Collectors;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/// A section that recycles the rejected first slot takes over the tag of the negotiated BUNDLE group, which keeps
/// running on its transport: the answer must keep that transport's `a=tls-id` (RFC 8842 section 5.3), or the offerer
/// takes the new value for a request to replace the DTLS association and restarts DTLS alone.
class RecycledTagAnswerTlsIdTest {
    /// {@return the `a=tls-id` values of the live sections of a description}
    private static Set<String> tlsIds(JsepDescription description) {
        return parse(description).media().stream().filter(section -> !section.isRejected())
                .map(section -> section.attribute(SdpAttribute.TlsId.class).orElseThrow().id())
                .collect(Collectors.toSet());
    }

    /// Negotiates audio and video, stops the audio (the tagged section) and negotiates its rejection.
    private static Peers.Peer[] callWithRejectedFirstSection() {
        var a = peer();
        var b = peer();
        var audio = a.pc().addTransceiver(MediaKind.AUDIO);
        a.pc().addTransceiver(MediaKind.VIDEO);
        negotiate(a, b);
        audio.stop();
        negotiate(a, b);
        return new Peers.Peer[]{a, b};
    }

    @Test
    @DisplayName("the answer to an offer whose new transceiver recycles the first slot keeps the transport's a=tls-id")
    void recycledByTransceiver() {
        var peers = callWithRejectedFirstSection();
        var a = peers[0];
        var b = peers[1];
        var before = tlsIds(b.pc().currentLocalDescription().orElseThrow());
        var transport = b.backend().last().transports().getFirst();

        a.pc().addTransceiver(MediaKind.AUDIO);
        negotiate(a, b);

        assertEquals(1, b.backend().last().transports().size(), "the group runs on one transport");
        assertEquals(transport.id(), b.backend().last().transports().getFirst().id(), "the group keeps its transport");
        assertEquals(before, tlsIds(b.pc().currentLocalDescription().orElseThrow()),
                "the answerer keeps the a=tls-id of the transport the group still runs on");
        assertFalse(a.backend().last().transports().getFirst().dtlsRestart(),
                "the offerer restarts DTLS on the transport of the BUNDLE group although nothing asked for it");
    }

    @Test
    @DisplayName("the answer to an offer whose data section recycles the first slot keeps the transport's a=tls-id")
    void recycledByDataChannel() {
        var peers = callWithRejectedFirstSection();
        var a = peers[0];
        var b = peers[1];
        var before = tlsIds(b.pc().currentLocalDescription().orElseThrow());

        a.pc().createDataChannel("chat");
        negotiate(a, b);

        assertEquals(before, tlsIds(b.pc().currentLocalDescription().orElseThrow()),
                "the answerer keeps the a=tls-id of the transport the group still runs on");
        assertFalse(a.backend().last().transports().getFirst().dtlsRestart(),
                "the offerer restarts DTLS on the transport of the BUNDLE group although nothing asked for it");
    }
}
