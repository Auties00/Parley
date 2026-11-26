package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.time.Duration;
import java.util.ArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Checks that the telephone-event packetizer marks only the first packet of each event, never the first packet of a
/// long event's later segment or a retransmitted segment report (RFC 4733 section 2.5.1.3), on the frames of
/// [DtmfToneSequence.Packet#toFrame(long)].
@DisplayName("telephone-event packetizer marker")
class TelephoneEventSegmentMarkerTest {
    @ParameterizedTest(name = "tones {0}, {1} ms each, at {2} Hz")
    @CsvSource({
            "5, 6000, 48000, 1",
            "55, 6000, 48000, 2",
            "123, 6000, 8000, 3",
            "1#9, 100, 48000, 3"
    })
    @DisplayName("marks the packets the tone sequence marks")
    void marksFirstPacketOfEachTone(String tones, long toneMillis, int clockRate, int markedPackets) {
        var sequence = new DtmfToneSequence(tones, Duration.ofMillis(toneMillis), DtmfToneSequence.DEFAULT_INTER_TONE_GAP);
        var packetizer = new TelephoneEventFormat(Codec.telephoneEvent(clockRate)).packetizer();
        var expected = new ArrayList<String>();
        var actual = new ArrayList<String>();
        for (var packet : sequence.packets(clockRate)) {
            var described = packet.sendTime().toMillis() + " ms, offset " + packet.timestampOffset() + ", "
                    + packet.event();
            if (packet.marker()) {
                expected.add(described);
            }
            if (packetizer.packetize(packet.toFrame(1_000_000L)).getFirst().marker()) {
                actual.add(described);
            }
        }
        assertEquals(markedPackets, expected.size(), "packets the sequence marks");
        assertEquals(expected, actual, "packets the packetizer marks");
    }
}
