package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// [TelephoneEventDetector#expire()] ends the event in progress and promises that "the packets of that event that
/// arrive later are ignored"; a long event split into segments keeps sending packets of the same event under the next
/// segment's timestamp, which must not be reported as a second event.
@DisplayName("an expired segmented telephone event is not reported again")
class TelephoneEventExpiredSegmentTest {
    @Test
    @DisplayName("the later segments of an expired tone report nothing")
    void laterSegmentsIgnored() throws PayloadFormatException {
        var rate = 48000;
        // A 3 s tone at 48 kHz spans three segments of at most 0xFFFF units
        var packets = new DtmfToneSequence("5", Duration.ofSeconds(3), Duration.ofMillis(70))
                .packets(rate, Duration.ofMillis(50), 10);
        var format = PayloadFormat.of(Codec.telephoneEvent(rate));
        var depacketizer = format.depacketizer();
        var detector = new TelephoneEventDetector();
        var reported = new ArrayList<TelephoneEventDetector.DetectedEvent>();
        var sequence = 0;
        var expired = false;
        for (var packet : packets) {
            var segment = packet.timestampOffset() / 0xFFFF;
            if (segment >= 1 && !expired) {
                // The receiver gave up waiting while the first segment was in progress
                detector.expire().ifPresent(reported::add);
                expired = true;
            }
            var payload = PacketizedPayload.of(packet.event().toBuffer(), packet.marker());
            var rtp = TestPackets.packet(101, payload.marker(), sequence++, 1000 + packet.timestampOffset(),
                    payload.payload());
            var frame = depacketizer.assemble(List.of(depacketizer.parse(rtp)));
            reported.addAll(detector.accept(frame));
        }
        detector.expire().ifPresent(reported::add);
        assertTrue(expired);
        assertEquals(1, reported.size(), "events reported: " + reported);
    }

    @Test
    @DisplayName("a new press of the same digit after an expired one is reported")
    void samePressAgainReported() throws PayloadFormatException {
        var detector = new TelephoneEventDetector();
        assertTrue(detector.accept(frame(1000, new TelephoneEvent(5, false, 10, 400))).isEmpty());
        var expired = detector.expire().orElseThrow();
        assertFalse(expired.ended());
        // A late packet of the expired event is still ignored
        assertTrue(detector.accept(frame(1000, new TelephoneEvent(5, true, 10, 800))).isEmpty());
        var again = detector.accept(frame(5000, new TelephoneEvent(5, true, 10, 800)));
        assertEquals(List.of(new TelephoneEventDetector.DetectedEvent(5, Optional.of('5'), 5000, 800, 10,
                true)), again);
    }

    private static EncodedFrame frame(long timestamp, TelephoneEvent event) {
        return EncodedFrame.of(MediaKind.AUDIO, event.toBuffer(), timestamp, true);
    }
}
