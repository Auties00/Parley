package com.github.auties00.parley.peer;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// An offer's `a=simulcast:recv h,m;l` asks for two simulcast streams, the first of which may be sent as `h` or as
/// `m`. RFC 8853 section 5.3.2 has the answerer "MUST NOT add simulcast streams", and an RTP stream "MUST only use a
/// single alternative rid-id at a time", so a sender with layers `h`, `m` and `l` answers `a=simulcast:send h;l` and
/// sends those two layers.
@DisplayName("an answer to an offer whose simulcast streams have alternatives")
class SimulcastAlternativesAnswerTest {
    @Test
    @DisplayName("sends one stream per offered stream, one alternative each")
    void oneAlternativePerStream() {
        var receiver = peer(builder -> builder.remoteTrackMode(RemoteTrackMode.RAW_PACKETS));
        var sender = peer();
        sender.pc().addTransceiver(LocalTrack.video("cam"), TransceiverInit.builder()
                .direction(TransceiverDirection.SENDONLY)
                .sendEncodings(List.of(Encoding.ofRid("h"), Encoding.ofRid("m"), Encoding.ofRid("l"))).build());
        Peers.negotiate(sender, receiver);
        // The receiver's re-offer keeps receiving the three layers; it now takes h or m as one stream
        var reoffer = receiver.pc().createOffer().sdp().replaceAll("a=simulcast:recv [^\r\n]*",
                "a=simulcast:recv h,m;l");
        sender.pc().setRemoteDescription(JsepDescription.offer(reoffer));
        var answer = sender.pc().createAnswer();
        sender.pc().setLocalDescription(answer);
        var simulcast = parse(answer).media().getFirst().attributes("simulcast");
        assertEquals(List.of("send h;l"), simulcast);
        var sent = sender.backend().last().media().getFirst().sendLayers().stream()
                .map(layer -> layer.rid().orElse("-")).toList();
        assertEquals(List.of("h", "l"), sent);
    }
}
