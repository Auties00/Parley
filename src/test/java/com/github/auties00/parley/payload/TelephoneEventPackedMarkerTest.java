package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Checks the marker bit of telephone-event frames that pack several events (RFC 4733 section 2.5.1.5), which the
/// format documents as frames of one or more blocks: the packet that records the beginning of an event carries the
/// marker bit, also when its RTP timestamp is the start of an earlier event it ends.
@DisplayName("telephone-event packetizer marker on packed events")
class TelephoneEventPackedMarkerTest {
    /// {@return a frame of event blocks starting at an RTP timestamp}
    private static EncodedFrame frame(long timestamp, TelephoneEvent... blocks) {
        var data = ByteBuffer.allocate(blocks.length * TelephoneEvent.SIZE);
        for (var block : blocks) {
            block.writeTo(data);
        }
        return EncodedFrame.of(MediaKind.AUDIO, data.flip(), timestamp, true);
    }

    @Test
    @DisplayName("marks the packet that packs the end of one event with the start of the next, and only it")
    void packedEventStart() {
        var packetizer = new TelephoneEventFormat(Codec.telephoneEvent(8000)).packetizer();
        // Digit 1 from timestamp 1000 for 1000 units, then digit 2 right after it, at 2000: the third packet ends 1
        // and records the beginning of 2, so it is packed (both are contiguous) and stamped with 1's start
        var frames = List.of(
                frame(1000, new TelephoneEvent(1, false, 10, 400)),
                frame(1000, new TelephoneEvent(1, false, 10, 800)),
                frame(1000, new TelephoneEvent(1, true, 10, 1000), new TelephoneEvent(2, false, 10, 200)),
                frame(2000, new TelephoneEvent(2, false, 10, 400)),
                frame(2000, new TelephoneEvent(2, true, 10, 600)));
        var markers = new ArrayList<Boolean>();
        for (var frame : frames) {
            markers.add(packetizer.packetize(frame).getFirst().marker());
        }
        // RFC 4733 section 2.5.1.5: "The M bit MUST be set if the packet records the beginning of at least one
        // event"; section 2.2.2: the marker bit indicates the beginning of a new event, so 2's later packets have none
        assertEquals(List.of(true, false, true, false, false), markers);
    }
}
