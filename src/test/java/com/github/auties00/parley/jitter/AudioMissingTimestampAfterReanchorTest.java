package com.github.auties00.parley.jitter;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.OpusFormat;
import com.github.auties00.parley.payload.TestPackets;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/// [AudioPlayout.Missing#rtpTimestamp()] is documented as "the RTP timestamp the missing audio would have had". After
/// the buffer re-anchors its timeline (a new SSRC, or a timestamp leap on the same SSRC), the reported value is the
/// buffer's internal timeline position, which no longer matches the stream's RTP timestamps.
@DisplayName("AudioPlayout.Missing timestamp after a re-anchored timeline")
class AudioMissingTimestampAfterReanchorTest {
    private final AtomicLong now = new AtomicLong(1_000_000_000L);

    @ParameterizedTest(name = "new SSRC: {0}")
    @ValueSource(booleans = {true, false})
    @DisplayName("reports the RTP timestamp of a packet lost after the re-anchor")
    void missingTimestamp(boolean newSsrc) {
        MonotonicClock clock = now::get;
        var buffer = AudioPlayoutBuffer.create(OpusFormat.defaults(), AudioPlayoutConfig.defaults().withClock(clock));
        var ssrc = 0x1234_5678L;
        var sequence = 100;
        var timestamp = 50_000L;
        var lostTimestamp = -1L;
        var missing = new ArrayList<Long>();
        for (var ms = 0; ms < 4_000; ms++) {
            if (ms % 20 == 0) {
                if (ms == 1_000) {
                    // The source changes (or its timestamps leap ahead by an hour on the same SSRC)
                    if (newSsrc) {
                        ssrc = 0x0BAD_CAFEL;
                    }
                    timestamp = 3_000_000_000L;
                }
                var lost = ms == 2_000;
                if (lost) {
                    lostTimestamp = timestamp;
                } else {
                    var payload = ByteBuffer.wrap(new byte[]{(byte) 0xF8, (byte) sequence, 1, 2});
                    buffer.insert(TestPackets.packet(111, false, sequence & 0xFFFF, timestamp & 0xFFFF_FFFFL, ssrc,
                            payload, Map.of(), List.of()), now.get());
                }
                sequence++;
                timestamp += 960;
            }
            now.addAndGet(1_000_000);
            Optional<AudioPlayout> outcome;
            while ((outcome = buffer.poll()).isPresent()) {
                if (outcome.get() instanceof AudioPlayout.Missing(var rtpTimestamp, var duration, _) && ms > 1_500
                        && ms < 3_500) {
                    missing.add(rtpTimestamp);
                }
            }
        }
        assertFalse(missing.isEmpty(), "the lost packet was concealed");
        assertEquals(List.of(lostTimestamp), missing, "the concealed frame's RTP timestamp");
    }
}
