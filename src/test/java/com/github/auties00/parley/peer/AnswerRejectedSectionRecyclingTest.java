package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.sdp.MediaDescription;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// RFC 9429 section 5.2.2: "If any RtpTransceiver has been added and there exists an m= section with a zero port in
/// the current local description or the current remote description, that m= section MUST be recycled" for it, at the
/// same index with a new MID. A section the answer rejected has a zero port in one of the two current descriptions
/// only (the answerer's), and both sides recycle it, as Chrome does.
@DisplayName("a section an answer rejected")
class AnswerRejectedSectionRecyclingTest {
    /// {@return the media type and identification tag of each section of a description}
    private static List<String> layout(JsepDescription description) {
        return parse(description).media().stream()
                .map(section -> section.media() + (section.isRejected() ? " rejected" : "") + " "
                        + section.mid().orElse("-"))
                .toList();
    }

    /// Runs an exchange in which the answerer, which has no video codec, rejects the offered video section.
    private static void rejectVideo(Peers.Peer offerer, Peers.Peer answerer) {
        offerer.pc().addTransceiver(MediaKind.AUDIO);
        offerer.pc().addTransceiver(MediaKind.VIDEO);
        Peers.negotiate(offerer, answerer);
        var answered = parse(offerer.pc().currentRemoteDescription().orElseThrow()).media();
        assertEquals(List.of(false, true), answered.stream().map(MediaDescription::isRejected).toList(),
                "the answer rejects the video section");
    }

    @Test
    @DisplayName("is recycled by the offerer's next offer for a new transceiver")
    void offererRecycles() {
        var offerer = peer();
        var answerer = peer(builder -> builder.codecs(CodecCatalog.defaultCodecs().stream()
                .filter(codec -> codec.kind() == MediaKind.AUDIO).toList()));
        rejectVideo(offerer, answerer);
        offerer.pc().addTransceiver(MediaKind.AUDIO);
        var offer = offerer.pc().createOffer();
        var sections = parse(offer).media();
        assertEquals(2, sections.size(), "the new transceiver takes the rejected index: " + layout(offer));
        assertEquals("audio", sections.get(1).media());
    }

    @Test
    @DisplayName("is recycled by the answerer's next offer for a new transceiver")
    void answererRecycles() {
        var offerer = peer();
        var answerer = peer(builder -> builder.codecs(CodecCatalog.defaultCodecs().stream()
                .filter(codec -> codec.kind() == MediaKind.AUDIO).toList()));
        rejectVideo(offerer, answerer);
        answerer.pc().addTransceiver(MediaKind.AUDIO);
        var offer = answerer.pc().createOffer();
        var sections = parse(offer).media();
        assertEquals(2, sections.size(), "the new transceiver takes the rejected index: " + layout(offer));
        assertEquals("audio", sections.get(1).media());
    }
}
