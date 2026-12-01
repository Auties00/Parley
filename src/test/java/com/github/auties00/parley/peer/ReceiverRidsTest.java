package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// Covers the simulcast layers a receiver lists, which an SFU picks the forwarded layer from.
@DisplayName("receiver simulcast layers")
class ReceiverRidsTest {
    @Test
    @DisplayName("lists the rids of the layers the publisher negotiated sending, and none without simulcast")
    void rids() {
        var publisher = peer();
        var sfu = peer(builder -> builder.remoteTrackMode(RemoteTrackMode.RAW_PACKETS));
        publisher.pc().addTransceiver(LocalTrack.video("cam"), TransceiverInit.builder()
                .sendEncodings(List.of(Encoding.ofRid("h"), Encoding.ofRid("m"), Encoding.ofRid("l"))).build());
        publisher.pc().addTransceiver(MediaKind.AUDIO);
        var offer = publisher.pc().createOffer();
        publisher.pc().setLocalDescription(offer);
        sfu.pc().setRemoteDescription(offer);
        var video = sfu.pc().getTransceivers().getFirst().receiver();
        var audio = sfu.pc().getTransceivers().get(1).receiver();
        assertEquals(List.of(), video.rids(), "nothing is negotiated before the answer");
        var answer = sfu.pc().createAnswer();
        sfu.pc().setLocalDescription(answer);
        publisher.pc().setRemoteDescription(answer);
        assertEquals(List.of("h", "m", "l"), video.rids());
        assertEquals(List.of(), audio.rids());
        negotiate(publisher, sfu);
        assertEquals(List.of("h", "m", "l"), video.rids(), "a renegotiation keeps the layers");
    }

    @Test
    @DisplayName("requests a key frame on a negotiated layer and refuses a layer the answer did not negotiate")
    void keyFrameLayers() {
        var publisher = peer();
        var sfu = peer(builder -> builder.remoteTrackMode(RemoteTrackMode.RAW_PACKETS));
        publisher.pc().addTransceiver(LocalTrack.video("cam"), TransceiverInit.builder()
                .sendEncodings(List.of(Encoding.ofRid("h"), Encoding.ofRid("l"))).build());
        publisher.pc().addTransceiver(MediaKind.VIDEO);
        negotiate(publisher, sfu);
        var simulcast = sfu.pc().getTransceivers().getFirst().receiver();
        var single = sfu.pc().getTransceivers().get(1).receiver();
        simulcast.requestKeyFrame("l");
        assertThrows(IllegalArgumentException.class, () -> simulcast.requestKeyFrame("m"), "a mistyped layer");
        assertThrows(IllegalArgumentException.class, () -> single.requestKeyFrame("h"), "no simulcast");
        single.requestKeyFrame();
        assertEquals(List.of("l", ""), sfu.backend().keyFrameRequests);
    }
}
