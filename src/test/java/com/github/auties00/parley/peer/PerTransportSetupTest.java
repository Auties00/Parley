package com.github.auties00.parley.peer;

import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.sdp.SdpAttribute;
import com.github.auties00.parley.sdp.SetupRole;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// Covers the `a=setup` of an answer to an unbundled offer: each transport is a DTLS association of its own, so each
/// section answers the role its own section offered (RFC 8842 section 5).
@DisplayName("per-transport answer setup role")
class PerTransportSetupTest {
    @Test
    @DisplayName("answers active and passive sections of one unbundled offer with their own complements")
    void mixedRoles() {
        var a = peer(builder -> builder.bundlePolicy(BundlePolicy.MAX_COMPAT));
        var b = peer();
        a.pc().addTransceiver(MediaKind.AUDIO);
        a.pc().addTransceiver(MediaKind.VIDEO);
        var sdp = a.pc().createOffer().sdp().replaceAll("a=group:BUNDLE[^\r\n]*\r\n", "");
        var video = sdp.indexOf("m=video");
        var offer = sdp.substring(0, video).replace("a=setup:actpass", "a=setup:active")
                + sdp.substring(video).replace("a=setup:actpass", "a=setup:passive");
        b.pc().setRemoteDescription(JsepDescription.offer(offer));
        var answer = b.pc().createAnswer();
        var roles = parse(answer).media().stream()
                .map(section -> section.attribute(SdpAttribute.Setup.class).orElseThrow().role()).toList();
        assertEquals(List.of(SetupRole.PASSIVE, SetupRole.ACTIVE), roles, answer.sdp());
        b.pc().setLocalDescription(answer);
        var transports = b.backend().last().transports();
        assertEquals(List.of(DtlsRole.SERVER, DtlsRole.CLIENT),
                transports.stream().map(Negotiated.Transport::dtlsRole).toList());
    }
}
