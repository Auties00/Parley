package com.github.auties00.parley.it;

import com.github.auties00.parley.peer.JsepDescription;

import java.util.stream.Collectors;

/// What two real peer connections over loopback make of a data section without `a=max-message-size`, for the literal
/// check of the default (RFC 8841 section 6: "If the SDP "max-message-size" attribute is not present, the default
/// value is 64K").
public final class MaxMessageSizeProbe {
    private MaxMessageSizeProbe() {
    }

    /// {@return the `maxMessageSize` of the answerer's SCTP transport once it applied an offer, and of the offerer's
    /// once it applied the answer, when neither description carries `a=max-message-size`; each is the smaller of the
    /// side's own limit and the peer's, which the attribute's absence makes the default}
    public static long[] absent() throws Exception {
        try (var offerer = Loopback.peer(); var answerer = Loopback.peer()) {
            offerer.pc.createDataChannel("probe");
            offerer.pc.setLocalDescription(offerer.pc.createOffer());
            answerer.pc.setRemoteDescription(JsepDescription.offer(strip(offerer.gatheredDescription().sdp())));
            answerer.pc.setLocalDescription(answerer.pc.createAnswer());
            var answer = strip(answerer.gatheredDescription().sdp());
            var answererView = answerer.pc.sctp().orElseThrow().maxMessageSize();
            offerer.pc.setRemoteDescription(JsepDescription.answer(answer));
            var offererView = offerer.pc.sctp().orElseThrow().maxMessageSize();
            return new long[]{answererView, offererView};
        }
    }

    /// {@return `sdp` without its `a=max-message-size` lines}
    private static String strip(String sdp) {
        return sdp.lines().filter(line -> !line.startsWith("a=max-message-size:"))
                .collect(Collectors.joining("\r\n", "", "\r\n"));
    }
}
