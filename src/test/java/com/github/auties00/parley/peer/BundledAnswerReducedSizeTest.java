package com.github.auties00.parley.peer;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// `a=rtcp-rsize` is an IDENTICAL attribute (RFC 8859), which an answer in the form RFC 9143 section 7.1.3 prescribes
/// writes in the answerer-tagged section only, and which then applies to every section of the BUNDLE group; the
/// README says descriptions in that form are accepted. The offerer negotiates reduced-size RTCP for the tagged section
/// alone: the other bundled section reports `reducedSize` false, and since the transport configures reduced size only
/// when every section of the group negotiated it, the tagged section's `reducedSize` true describes RTCP the shared
/// transport does not send.
@DisplayName("an RFC 9143 answer with a=rtcp-rsize in the tagged section only")
class BundledAnswerReducedSizeTest {
    @Test
    @DisplayName("negotiates reduced-size RTCP for every section of the BUNDLE group")
    void reducedSizeForTheGroup() {
        var a = peer();
        var b = peer();
        a.pc().addTrack(LocalTrack.audio("mic"), List.of("s"));
        a.pc().addTrack(LocalTrack.video("cam"), List.of("s"));
        var offer = a.pc().createOffer();
        a.pc().setLocalDescription(offer);
        b.pc().setRemoteDescription(offer);
        var answer = b.pc().createAnswer();
        b.pc().setLocalDescription(answer);
        // The second section is bundled into the first, the answerer-tagged one: RFC 9143 section 7.1.3 keeps the
        // IDENTICAL and TRANSPORT attributes out of it
        var rfc9143 = new StringBuilder();
        var section = -1;
        for (var line : answer.sdp().split("\r\n")) {
            if (line.startsWith("m=")) {
                section++;
            }
            if (section == 1 && (line.startsWith("a=rtcp-rsize") || line.startsWith("a=rtcp-mux")
                    || line.startsWith("a=ice-") || line.startsWith("a=fingerprint") || line.startsWith("a=setup")
                    || line.startsWith("a=tls-id"))) {
                continue;
            }
            rfc9143.append(line).append("\r\n");
        }
        a.pc().setRemoteDescription(JsepDescription.answer(rfc9143.toString()));
        var reducedSize = a.backend().last().media().stream()
                .map(media -> media.mid() + "=" + media.reducedSizeRtcp()).toList();
        assertEquals(List.of("0=true", "1=true"), reducedSize, "reduced-size RTCP per section");
        var reported = a.pc().getSenders().stream().map(sender -> sender.getParameters().rtcp().reducedSize())
                .toList();
        assertEquals(List.of(true, true), reported, "RtcpParameters.reducedSize of the senders sharing one transport");
    }
}
