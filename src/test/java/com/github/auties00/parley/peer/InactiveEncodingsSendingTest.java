package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers [LocalTrack#isSending()] for a sender paused through `setParameters`: with no encoding that sends media
/// every write is dropped, so the track does not report that it sends.
@DisplayName("isSending of a track whose sender has no active encoding")
class InactiveEncodingsSendingTest {
    @Test
    @DisplayName("is false while every encoding is inactive or capped at 0, and true again once one sends")
    void followsEncodings() {
        var a = peer();
        var track = LocalTrack.audio("mic");
        var sender = a.pc().addTrack(track, List.of());
        var seen = new CopyOnWriteArrayList<EncodedFrame>();
        sender.setPipeline(new PeerApiTest.RecordingSink(seen, sender), sender.layers());
        assertTrue(track.isSending());
        track.write(frame());
        assertEquals(1, seen.size());
        var parameters = sender.getParameters();
        sender.setParameters(parameters.withEncodings(List.of(parameters.encodings().getFirst().withActive(false))));
        assertFalse(track.isSending(), "the only encoding is inactive");
        track.write(frame());
        assertEquals(1, seen.size());
        assertEquals(1, track.framesDropped());
        parameters = sender.getParameters();
        sender.setParameters(parameters.withEncodings(List.of(parameters.encodings().getFirst().withActive(true)
                .withMaxBitrate(0))));
        assertFalse(track.isSending(), "a cap of 0 sends nothing");
        parameters = sender.getParameters();
        sender.setParameters(parameters.withEncodings(List.of(parameters.encodings().getFirst()
                .withMaxBitrate(64_000))));
        assertTrue(track.isSending());
        track.write(frame());
        assertEquals(2, seen.size());
        a.pc().close();
    }

    private static EncodedFrame frame() {
        return EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(new byte[]{1, 2, 3}), 0, true);
    }
}
