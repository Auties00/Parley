package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A receiver in `RAW_PACKETS` mode (an SFU) negotiates receiving three simulcast layers from a publisher, then makes
/// an offer of its own, as an SFU does to add the tracks it forwards. RFC 9429 section 3.7 has established simulcast
/// continue through a re-offer, so the re-offer keeps `a=rid ... recv` and `a=simulcast:recv` for the publisher's
/// section and the publisher keeps sending its three layers.
@DisplayName("simulcast established with a receiver that re-offers")
class SimulcastLostOnReceiverReofferTest {
    /// {@return the `a=rid` and `a=simulcast` lines of the first media section of a description}
    private static List<String> simulcastLines(JsepDescription description) {
        return parse(description).media().getFirst().lines().stream().map(Object::toString)
                .filter(line -> line.startsWith("a=rid") || line.startsWith("a=simulcast")).toList();
    }

    @Test
    @DisplayName("the receiver's re-offer keeps the three layers it receives, and the publisher keeps sending them")
    void receiverReoffer() {
        var publisher = peer();
        var sfu = peer(builder -> builder.remoteTrackMode(RemoteTrackMode.RAW_PACKETS));
        var sender = publisher.pc().addTransceiver(LocalTrack.video("cam"), TransceiverInit.builder()
                .direction(TransceiverDirection.SENDONLY)
                .sendEncodings(List.of(Encoding.ofRid("h"), Encoding.ofRid("m"), Encoding.ofRid("l"))).build())
                .sender();
        negotiate(publisher, sfu);
        var receiver = sfu.pc().getTransceivers().getFirst().receiver();
        assertEquals(List.of("h", "m", "l"), receiver.rids(), "the first negotiation receives three layers");

        // the SFU adds a track it forwards to the publisher, which takes a negotiation it offers
        sfu.pc().addTransceiver(MediaKind.AUDIO);
        var reoffer = sfu.pc().createOffer();
        var offered = simulcastLines(reoffer);
        negotiate(sfu, publisher);
        var answered = simulcastLines(publisher.pc().currentLocalDescription().orElseThrow());

        assertAll(
                () -> assertEquals(List.of("h", "m", "l"), receiver.rids(), "the layers the SFU receives after its "
                        + "re-offer, whose video section carries " + offered + " and is answered with " + answered),
                () -> assertEquals(3, sender.getParameters().encodings().size(),
                        "the encodings the publisher sends after answering the SFU's re-offer"),
                () -> assertTrue(answered.stream().anyMatch(line -> line.startsWith("a=simulcast:send")),
                        "the publisher's answer sends no simulcast: " + answered));
    }
}
