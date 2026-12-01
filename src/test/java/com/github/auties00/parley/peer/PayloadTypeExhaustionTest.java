package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;

/// Found by the randomized negotiation fuzzer (seed 1405): a connection whose payload type table was filled by its
/// own offers in another numbering than the one its peer's offers use cannot create its next offer
/// ("no dynamic payload type left"), since both numberings stay reserved for one set of codecs.
class PayloadTypeExhaustionTest {
    static List<Encoding> simulcast() {
        return List.of(Encoding.ofRid("h"), Encoding.ofRid("m"), Encoding.ofRid("l"));
    }

    @Test
    @DisplayName("a connection that narrowed then reset its codec preferences, across a glare, can still offer")
    void glareAfterNarrowPreferences() {
        var a = peer(c -> c.bundlePolicy(BundlePolicy.MAX_BUNDLE));
        var b = peer(c -> c.bundlePolicy(BundlePolicy.MAX_BUNDLE));
        b.pc().addTrack(LocalTrack.video("cam"));
        var vp9Profile2 = b.pc().getCapabilities(MediaKind.VIDEO).codecs().stream()
                .filter(codec -> codec.mimeType().equalsIgnoreCase("video/VP9")
                        && "2".equals(codec.formatParameters().get("profile-id"))).findFirst().orElseThrow();
        var narrowed = b.pc().getTransceivers().getFirst();
        narrowed.setCodecPreferences(List.of(vp9Profile2));
        Peers.negotiate(b, a);
        a.pc().getTransceivers().getFirst().setDirection(TransceiverDirection.INACTIVE);
        b.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.builder().direction(TransceiverDirection.SENDONLY)
                .sendEncodings(simulcast()).build());
        Peers.negotiate(a, b);
        narrowed.setCodecPreferences(List.of());
        a.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.SENDONLY));
        b.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.builder().direction(TransceiverDirection.SENDONLY)
                .sendEncodings(simulcast()).build());
        // Glare: a's offer wins, b's pending offer is rolled back implicitly
        a.pc().setLocalDescription(a.pc().createOffer());
        b.pc().setLocalDescription(b.pc().createOffer());
        b.pc().setRemoteDescription(a.pc().localDescription().orElseThrow());
        b.pc().setLocalDescription(b.pc().createAnswer());
        a.pc().setRemoteDescription(b.pc().localDescription().orElseThrow());
        Peers.negotiate(a, b);
        // b's next offer ran out of dynamic payload types ("no dynamic payload type left") before the fix
        assertDoesNotThrow(() -> Peers.negotiate(b, a));
    }
}
