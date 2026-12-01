package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashSet;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertFalse;

/// Covers the identification tags of recycled sections: a recycled section gets a new MID value (RFC 9429 section
/// 5.2.2), never one an earlier section of the session used, even after every description that held it moved on.
@DisplayName("identification tags are never reused")
class MidReuseTest {
    @Test
    @DisplayName("a section recycled after two stops takes a tag no earlier section used")
    void recycledAfterTwoStops() {
        var a = peer();
        var b = peer();
        var used = new HashSet<String>();
        var audio = a.pc().addTransceiver(MediaKind.AUDIO);
        var video = a.pc().addTransceiver(MediaKind.VIDEO);
        negotiate(a, b);
        audio.mid().ifPresent(used::add);
        video.mid().ifPresent(used::add);
        video.stop();
        negotiate(a, b);
        negotiate(a, b);
        var secondVideo = a.pc().addTransceiver(MediaKind.VIDEO);
        negotiate(a, b);
        assertFalse(used.contains(secondVideo.mid().orElseThrow()), "used: " + used);
        used.add(secondVideo.mid().orElseThrow());
        audio.stop();
        negotiate(a, b);
        var secondAudio = a.pc().addTransceiver(MediaKind.AUDIO);
        negotiate(a, b);
        var mid = secondAudio.mid().orElseThrow();
        assertFalse(used.contains(mid), "the new audio took " + mid + " of " + used);
    }
}
