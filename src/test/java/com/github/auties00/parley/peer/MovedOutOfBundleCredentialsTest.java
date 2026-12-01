package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// A max-compat offerer adds a section to the negotiated BUNDLE group with the group's ICE credentials, and the
/// answer accepts the section outside the group with credentials of its own (RFC 9143 section 7.3.2). The offer named
/// no other local credentials for the section, so the offerer must refuse the answer rather than run the section on a
/// transport whose credentials the peer never received.
@DisplayName("credentials of a section the answer moves out of the BUNDLE group")
class MovedOutOfBundleCredentialsTest {
    @Test
    @DisplayName("an answer that runs a section outside the group on the group's offered transport is refused")
    void movedSectionIsRefused() {
        var a = peer(builder -> builder.bundlePolicy(BundlePolicy.MAX_COMPAT));
        var b = peer();
        a.pc().addTransceiver(MediaKind.AUDIO);
        negotiate(a, b);
        a.pc().addTransceiver(MediaKind.VIDEO);
        var offer = a.pc().setLocalDescription();
        b.pc().setRemoteDescription(offer);
        // the answer accepts a=mid:1 outside the group, on a transport of its own
        var answer = b.pc().setLocalDescription().sdp().replace("a=group:BUNDLE 0 1", "a=group:BUNDLE 0");
        var sections = answer.split("(?=m=)");
        sections[2] = sections[2].replaceAll("a=ice-ufrag:[^\r]*", "a=ice-ufrag:ownUfragOfMid1")
                .replaceAll("a=ice-pwd:[^\r]*", "a=ice-pwd:ownPasswordOfMid1xxxxxxxx");
        assertThrows(InvalidAccessException.class,
                () -> a.pc().setRemoteDescription(JsepDescription.answer(String.join("", sections))));
        assertEquals(SignalingState.HAVE_LOCAL_OFFER, a.pc().signalingState());
    }
}
