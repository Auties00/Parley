package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.EncodedFrame;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static com.github.auties00.parley.payload.InterleavedH265.Unit;
import static com.github.auties00.parley.payload.InterleavedH265.annexB;
import static com.github.auties00.parley.payload.InterleavedH265.depackBufNalus;
import static com.github.auties00.parley.payload.InterleavedH265.idr;
import static com.github.auties00.parley.payload.InterleavedH265.maxDonDiff;
import static com.github.auties00.parley.payload.InterleavedH265.trail;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// A sender within its declared `sprop-depack-buf-nalus` may send the first NAL unit of an access unit many packets
/// before the next one: the packets in between are units of earlier access units, which only count once each against
/// the buffer size. When that first unit is lost, the access unit's first received packet arrives more than
/// `sprop-depack-buf-nalus` packets after the loss, so the deinterleaver takes the access unit for complete and hands
/// out a frame with a hole, as a frame whose only dependency (a complete key frame) was released: its documentation
/// says a frame a lost packet may belong to is found incomplete and dropped.
@DisplayName("H.265 deinterleaver with the lost first unit of an access unit sent early")
class H265DeinterleaverLostEarlyUnitTest {
    @Test
    void lostEarlyUnitDropsItsFrame() {
        // AU 0 and AU 1: IDR pictures with their parameter sets; AU 2: a picture of two slices
        var decoding = List.of(
                new Unit(0, 0, InterleavedH265.VPS), new Unit(0, 1, InterleavedH265.SPS),
                new Unit(0, 2, InterleavedH265.PPS), new Unit(0, 3, idr(true, 1)),
                new Unit(1, 4, InterleavedH265.VPS), new Unit(1, 5, InterleavedH265.SPS),
                new Unit(1, 6, InterleavedH265.PPS), new Unit(1, 7, idr(true, 2)),
                new Unit(2, 8, trail(true, 3)), new Unit(2, 9, trail(false, 4)));
        // AU 2's first slice goes out early, between AU 0's SPS and PPS
        var transmission = List.of(decoding.get(0), decoding.get(1), decoding.get(8), decoding.get(2),
                decoding.get(3), decoding.get(4), decoding.get(5), decoding.get(6), decoding.get(7), decoding.get(9));
        // The order the sender declares: one unit ahead of its decoding position at most, DON spread 6
        assertEquals(1, depackBufNalus(transmission));
        assertEquals(6, maxDonDiff(transmission));
        var deinterleaver = InterleavedH265.format(maxDonDiff(transmission), depackBufNalus(transmission), 0)
                .deinterleaver(DepacketizerConfig.none()).orElseThrow();
        var packets = InterleavedH265.packets(transmission, 100);
        var frames = new ArrayList<EncodedFrame>();
        for (var index = 0; index < packets.size(); index++) {
            if (index == 2) {
                // AU 2's first slice is lost
                deinterleaver.skip();
            } else {
                frames.addAll(TestPackets.add(deinterleaver, packets.get(index)));
            }
        }
        frames.addAll(deinterleaver.flush());
        for (var frame : frames) {
            var accessUnit = (int) (frame.rtpTimestamp() / 3000);
            assertArrayEquals(annexB(decoding, accessUnit), frame.toByteArray(),
                    "access unit " + accessUnit + " handed out without its lost slice (frame id "
                            + frame.metadata().frameId() + ", dependencies " + frame.metadata().dependencies() + ")");
        }
    }
}
