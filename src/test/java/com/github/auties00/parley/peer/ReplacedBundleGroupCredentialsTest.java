package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.sdp.SdpAttribute;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// When every section of the negotiated BUNDLE group is rejected and a new section takes the tag over, the offerer
/// must run the new group on the transport whose ICE credentials its offer gave the tagged section, the ones the peer
/// checks connectivity with (RFC 8839 section 5.4, RFC 9143 section 7.5).
@DisplayName("credentials of a BUNDLE group that replaces the negotiated one")
class ReplacedBundleGroupCredentialsTest {
    @Test
    @DisplayName("the transport the offerer runs the new group on has the credentials its offer announced")
    void offeredCredentialsRunTheGroup() {
        var a = peer();
        var b = peer();
        var first = a.pc().addTransceiver(MediaKind.AUDIO);
        negotiate(a, b);
        first.stop();
        a.pc().addTransceiver(MediaKind.AUDIO);
        var offer = a.pc().setLocalDescription();
        b.pc().setRemoteDescription(offer);
        a.pc().setRemoteDescription(b.pc().setLocalDescription());
        var sdp = parse(offer);
        var section = sdp.mediaByMid("1").orElseThrow();
        var announced = sdp.attribute(section, SdpAttribute.IceUfrag.class).orElseThrow().ufrag();
        var transport = a.backend().last().transports().stream().filter(value -> value.mids().contains("1"))
                .findFirst().orElseThrow();
        assertEquals(announced, transport.local().usernameFragment(), "the offer announced " + announced
                + " for a=mid:1, but the offerer runs it on transport " + transport.id() + " with "
                + transport.local().usernameFragment());
        assertEquals(transport.local(), b.backend().last().transports().getFirst().remote(),
                "the answerer checks connectivity with credentials the offerer's transport does not have");
    }
}
